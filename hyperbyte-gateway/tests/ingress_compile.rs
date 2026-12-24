use std::net::SocketAddr;

use hyperbyte_gateway::controller::{backend_policy, compile, ClusterView, WatchConfig};
use hyperbyte_gateway::plan::{match_request, LbPolicy, Plan};
use k8s_openapi::api::core::v1::{Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::Ingress;

fn obj<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).unwrap()
}

#[test]
fn compiles_prefix_exact_and_endpoints() {
    let ingress: Ingress = obj(serde_json::json!({
        "metadata": {"name": "app", "namespace": "shop"},
        "spec": {
            "ingressClassName": "nginx",
            "rules": [{
                "host": "shop.example",
                "http": {"paths": [
                    {"path": "/foo", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}},
                    {"path": "/foo/exact", "pathType": "Exact", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
                ]}
            }]
        }
    }));
    let service: Service = obj(serde_json::json!({
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"ports": [{"name": "http", "port": 80, "targetPort": 8080}]}
    }));
    let slice: EndpointSlice = obj(serde_json::json!({
        "metadata": {
            "name": "web-a",
            "namespace": "shop",
            "labels": {"kubernetes.io/service-name": "web"}
        },
        "addressType": "IPv4",
        "endpoints": [
            {"addresses": ["10.0.0.8"], "conditions": {"ready": true}},
            {"addresses": ["10.0.0.9"], "conditions": {"ready": false}}
        ],
        "ports": [{"name": "http", "port": 8080}]
    }));
    let out = compile(
        &WatchConfig::default(),
        &ClusterView {
            ingresses: &[ingress],
            services: &[service],
            slices: &[slice],
            secrets: &[],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        },
    );
    assert!(out.rejected.is_empty());
    let hit = match_request(&out.plan, "shop.example", "/foo/bar").unwrap();
    assert_eq!(hit.backend_id, "shop/web/80");
    let exact = match_request(&out.plan, "shop.example", "/foo/exact").unwrap();
    assert_eq!(exact.path_idx, Some(1));
    assert!(match_request(&out.plan, "shop.example", "/foobar").is_none());
    let set = out.plan.backends["shop/web/80"].set.load();
    let addrs: Vec<SocketAddr> = set.endpoints.iter().map(|ep| ep.addr).collect();
    assert_eq!(addrs, vec!["10.0.0.8:8080".parse().unwrap()]);
}

#[test]
fn rejects_snippets_and_applies_annotations() {
    let bad: Ingress = obj(serde_json::json!({
        "metadata": {
            "name": "bad",
            "namespace": "shop",
            "annotations": {"nginx.ingress.kubernetes.io/configuration-snippet": "deny all;"}
        },
        "spec": {
            "ingressClassName": "nginx",
            "rules": [{"host": "bad.example", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
            ]}}]
        }
    }));
    let good: Ingress = obj(serde_json::json!({
        "metadata": {
            "name": "app",
            "namespace": "shop",
            "annotations": {
                "nginx.ingress.kubernetes.io/use-regex": "true",
                "nginx.ingress.kubernetes.io/rewrite-target": "/$2",
                "nginx.ingress.kubernetes.io/load-balance": "least_conn",
                "nginx.ingress.kubernetes.io/proxy-body-size": "8m",
                "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS",
                "nginx.ingress.kubernetes.io/cors-enable": "true",
                "nginx.ingress.kubernetes.io/whitelist-source-range": "10.0.0.0/8",
                "nginx.ingress.kubernetes.io/affinity": "cookie"
            }
        },
        "spec": {
            "ingressClassName": "nginx",
            "rules": [{"host": "app.example", "http": {"paths": [
                {"path": "/api(/|$)(.*)", "pathType": "ImplementationSpecific", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
            ]}}]
        }
    }));
    let service: Service = obj(serde_json::json!({
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
    }));
    let out = compile(
        &WatchConfig::default(),
        &ClusterView {
            ingresses: &[bad, good],
            services: &[service],
            slices: &[],
            secrets: &[],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        },
    );
    assert!(out.rejected.iter().any(|line| line.contains("snippet")));
    assert!(match_request(&out.plan, "bad.example", "/").is_none());
    let found = match_request(&out.plan, "app.example", "/api/v1").unwrap();
    let rule = &out.plan.hosts[found.host_idx].paths[found.path_idx.unwrap()];
    assert_eq!(rule.rewrite.as_deref(), Some("/$2"));
    assert_eq!(rule.body_limit, Some(8 * 1024 * 1024));
    assert!(rule.cors.is_some());
    assert_eq!(rule.whitelist.len(), 1);
    assert!(rule.affinity.is_some());
    assert_eq!(backend_policy(&out.plan, &rule.backend), Some(LbPolicy::LeastConn));
    let set = out.plan.backends[&rule.backend].set.load();
    assert!(set.protocol.tls());
    let _secret: Secret = obj(serde_json::json!({
        "metadata": {"name": "unused", "namespace": "shop"},
        "data": {"auth": "dXNlcjpwYXNz"}
    }));
}

fn two_ingresses(first: (&str, &str, &str), second: (&str, &str, &str)) -> hyperbyte_gateway::plan::Plan {
    // (name, creationTimestamp, path); both on host app.example, Service web in shop.
    let mk = |(name, created, path): (&str, &str, &str), svc: &str| -> Ingress {
        obj(serde_json::json!({
            "metadata": {"name": name, "namespace": "shop", "creationTimestamp": created},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [
                {"path": path, "pathType": "Prefix", "backend": {"service": {"name": svc, "port": {"number": 80}}}}
            ]}}]}
        }))
    };
    let svc = |name: &str| -> Service {
        obj(serde_json::json!({"metadata": {"name": name, "namespace": "shop"}, "spec": {"ports": [{"name": "http", "port": 80}]}}))
    };
    compile(
        &WatchConfig::default(),
        &ClusterView {
            ingresses: &[mk(first, "one"), mk(second, "two")],
            services: &[svc("one"), svc("two")],
            slices: &[],
            secrets: &[],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        },
    )
    .plan
}

#[test]
fn ingresses_sharing_a_host_merge_into_one_server() {
    let plan = two_ingresses(("admin", "2024-01-01T00:00:00Z", "/admin"), ("public", "2024-01-02T00:00:00Z", "/public"));
    assert_eq!(match_request(&plan, "app.example", "/admin/x").unwrap().backend_id, "shop/one/80");
    assert_eq!(match_request(&plan, "app.example", "/public/x").unwrap().backend_id, "shop/two/80");
}

#[test]
fn identical_paths_go_to_the_oldest_ingress() {
    // "zeta" is older than "alpha", so it wins even though it sorts last by name.
    let plan = two_ingresses(("zeta", "2024-01-01T00:00:00Z", "/"), ("alpha", "2024-06-01T00:00:00Z", "/"));
    assert_eq!(match_request(&plan, "app.example", "/x").unwrap().backend_id, "shop/one/80");
}

#[test]
fn next_upstream_tries_annotation_is_compiled() {
    let mk = |annotations: serde_json::Value| -> Ingress {
        obj(serde_json::json!({
            "metadata": {"name": "app", "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
            ]}}]}
        }))
    };
    let tries_of = |ing: Ingress| {
        let out = compile(
            &WatchConfig::default(),
            &ClusterView {
                ingresses: &[ing],
                services: &[],
                slices: &[],
                secrets: &[],
                config: None,
                default_secret: None,
                gateway_classes: &[],
                gateways: &[],
                http_routes: &[],
                grants: &[],
                namespaces: &[],
            },
        );
        out.plan.hosts[0].paths[0].next_upstream.tries
    };
    assert_eq!(tries_of(mk(serde_json::json!({"nginx.ingress.kubernetes.io/proxy-next-upstream-tries": "5"}))), 5);
    assert_eq!(tries_of(mk(serde_json::json!({}))), 3);
}

#[test]
fn proxy_buffer_size_comes_from_annotation_and_configmap() {
    let ing: Ingress = obj(serde_json::json!({
        "metadata": {"name": "app", "namespace": "shop",
            "annotations": {"nginx.ingress.kubernetes.io/proxy-buffer-size": "16k"}},
        "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
        ]}}]}
    }));
    let config: k8s_openapi::api::core::v1::ConfigMap = obj(serde_json::json!({
        "metadata": {"name": "cfg", "namespace": "hyperbyte-gateway"},
        "data": {"proxy-buffer-size": "8k"}
    }));
    let compile_with = |config: Option<&k8s_openapi::api::core::v1::ConfigMap>| {
        compile(
            &WatchConfig::default(),
            &ClusterView {
                ingresses: std::slice::from_ref(&ing),
                services: &[],
                slices: &[],
                secrets: &[],
                config,
                default_secret: None,
                gateway_classes: &[],
                gateways: &[],
                http_routes: &[],
                grants: &[],
                namespaces: &[],
            },
        )
        .plan
    };
    let plain = compile_with(None);
    assert_eq!(plain.proxy_buffer_size, 4 * 1024, "ingress-nginx default");
    assert_eq!(plain.hosts[0].paths[0].proxy_buffer_size, Some(16 * 1024));
    assert_eq!(compile_with(Some(&config)).proxy_buffer_size, 8 * 1024);
}

#[test]
fn enable_cors_is_the_ingress_nginx_annotation() {
    let ing: Ingress = obj(serde_json::json!({
        "metadata": {"name": "app", "namespace": "shop",
            "annotations": {"nginx.ingress.kubernetes.io/enable-cors": "true",
                            "nginx.ingress.kubernetes.io/cors-allow-origin": "https://a.example"}},
        "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
        ]}}]}
    }));
    let plan = compile(
        &WatchConfig::default(),
        &ClusterView {
            ingresses: &[ing],
            services: &[],
            slices: &[],
            secrets: &[],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        },
    )
    .plan;
    let cors = plan.hosts[0].paths[0].cors.as_ref().expect("enable-cors must turn CORS on");
    assert_eq!(cors.allow_origins, ["https://a.example"]);
}

#[test]
fn proxy_ssl_verify_annotation_is_compiled() {
    let mk = |annotations: serde_json::Value| -> Ingress {
        obj(serde_json::json!({
            "metadata": {"name": "app", "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
            ]}}]}
        }))
    };
    let verify_of = |ing: Ingress| {
        compile(
            &WatchConfig::default(),
            &ClusterView {
                ingresses: &[ing],
                services: &[],
                slices: &[],
                secrets: &[],
                config: None,
                default_secret: None,
                gateway_classes: &[],
                gateways: &[],
                http_routes: &[],
                grants: &[],
                namespaces: &[],
            },
        )
        .plan
        .hosts[0]
            .paths[0]
            .proxy_ssl_verify
    };
    assert!(verify_of(mk(serde_json::json!({"nginx.ingress.kubernetes.io/proxy-ssl-verify": "on"}))));
    assert!(!verify_of(mk(serde_json::json!({"nginx.ingress.kubernetes.io/proxy-ssl-verify": "off"}))));
    assert!(!verify_of(mk(serde_json::json!({}))), "ingress-nginx default is off");
}

#[test]
fn configmap_proxy_body_size_zero_means_no_limit() {
    let config: k8s_openapi::api::core::v1::ConfigMap = obj(serde_json::json!({
        "metadata": {"name": "cfg", "namespace": "hyperbyte-gateway"},
        "data": {"proxy-body-size": "0"}
    }));
    let plan = compile(
        &WatchConfig::default(),
        &ClusterView {
            ingresses: &[],
            services: &[],
            slices: &[],
            secrets: &[],
            config: Some(&config),
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        },
    )
    .plan;
    assert_eq!(plan.body_limit, usize::MAX, "ingress-nginx: 0 disables the limit");
}

#[test]
fn regex_paths_match_from_the_start_ignoring_case_longest_first() {
    use hyperbyte_gateway::plan::match_request;
    let path = |p: &str| serde_json::json!({"path": p, "pathType": "ImplementationSpecific", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    let ingress: Ingress = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "re", "namespace": "shop", "annotations": {"nginx.ingress.kubernetes.io/use-regex": "true"}},
        "spec": {"ingressClassName": "nginx", "rules": [{"host": "re.example", "http": {"paths": [path("/admin"), path("/admin/users|/people")]}}]}
    }))
    .unwrap();
    let view = ClusterView {
        ingresses: &[ingress],
        services: &[],
        slices: &[],
        secrets: &[],
        config: None,
        default_secret: None,
        gateway_classes: &[],
        gateways: &[],
        http_routes: &[],
        grants: &[],
        namespaces: &[],
    };
    let plan = compile(&WatchConfig::default(), &view).plan;
    let label =
        |p: &str| match_request(&plan, "re.example", p).map(|m| plan.hosts[m.host_idx].paths[m.path_idx.unwrap()].path_label.clone());
    assert_eq!(label("/admin/x").as_deref(), Some("/admin"));
    assert_eq!(label("/ADMIN").as_deref(), Some("/admin"));
    assert_eq!(label("/public/admin"), None);
    assert_eq!(label("/x/people"), None, "every alternative is anchored");
    assert_eq!(label("/admin/users").as_deref(), Some("/admin/users|/people"));
}

#[test]
fn ingresses_may_reach_one_service_port_in_different_ways() {
    let ingress = |name: &str, annotations: serde_json::Value| -> Ingress {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": name, "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "x.example", "http": {"paths": [
                {"path": format!("/{name}"), "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}
        }))
        .unwrap()
    };
    let view = ClusterView {
        ingresses: &[
            ingress("plain", serde_json::json!({})),
            ingress("grpc", serde_json::json!({"nginx.ingress.kubernetes.io/backend-protocol": "GRPC"})),
            ingress("least", serde_json::json!({"nginx.ingress.kubernetes.io/load-balance": "least_conn"})),
        ],
        services: &[],
        slices: &[],
        secrets: &[],
        config: None,
        default_secret: None,
        gateway_classes: &[],
        gateways: &[],
        http_routes: &[],
        grants: &[],
        namespaces: &[],
    };
    let plan = compile(&WatchConfig::default(), &view).plan;
    let used = |path: &str| {
        let hit = hyperbyte_gateway::plan::match_request(&plan, "x.example", path).unwrap();
        let set = plan.backends[&hit.backend_id].set.load();
        (hit.backend_id, set.protocol, set.policy.clone())
    };
    use hyperbyte_gateway::plan::Protocol;
    assert_eq!(used("/plain"), ("shop/web/80".to_string(), Protocol::Http, LbPolicy::RoundRobin));
    assert_eq!(used("/grpc"), ("shop/web/80/grpc".to_string(), Protocol::Grpc, LbPolicy::RoundRobin));
    assert_eq!(used("/least"), ("shop/web/80/least_conn".to_string(), Protocol::Http, LbPolicy::LeastConn));
}

fn one_ingress(host: &str, path: &str, annotations: serde_json::Value, tls: serde_json::Value) -> Ingress {
    serde_json::from_value(serde_json::json!({
        "metadata": {"name": format!("i{}", path.len()), "namespace": "shop", "annotations": annotations},
        "spec": {"ingressClassName": "nginx", "tls": tls, "rules": [{"host": host, "http": {"paths": [
            {"path": path, "pathType": "ImplementationSpecific", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}
    }))
    .unwrap()
}

fn plan_of(ingresses: &[Ingress], service_port: serde_json::Value, slice_ports: serde_json::Value, secrets: &[Secret]) -> Plan {
    let service: Service =
        serde_json::from_value(serde_json::json!({"metadata": {"name": "web", "namespace": "shop"}, "spec": {"ports": [service_port]}}))
            .unwrap();
    let slice: EndpointSlice = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "web-1", "namespace": "shop", "labels": {"kubernetes.io/service-name": "web"}},
        "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.1"]}], "ports": slice_ports}))
    .unwrap();
    let view = ClusterView {
        ingresses,
        services: &[service],
        slices: &[slice],
        secrets,
        config: None,
        default_secret: None,
        gateway_classes: &[],
        gateways: &[],
        http_routes: &[],
        grants: &[],
        namespaces: &[],
    };
    compile(&WatchConfig::default(), &view).plan
}

#[test]
fn a_service_port_finds_the_pods_port() {
    use serde_json::json;
    let cases = [
        ("named target, unnamed port", json!({"port": 80, "targetPort": "http"}), json!([{"name": "", "port": 8080}]), Some(8080)),
        ("the same, name left out", json!({"port": 80, "targetPort": "http"}), json!([{"port": 8080}]), Some(8080)),
        ("numbered target, unnamed port", json!({"port": 80, "targetPort": 8080}), json!([{"name": "", "port": 8080}]), Some(8080)),
        ("no target", json!({"port": 80}), json!([{"name": "", "port": 80}]), Some(80)),
        (
            "named port among others",
            json!({"name": "web", "port": 80, "targetPort": "x"}),
            json!([{"name": "admin", "port": 1}, {"name": "web", "port": 9}]),
            Some(9),
        ),
        ("hand-written slice", json!({"name": "web", "port": 80, "targetPort": "x"}), json!([{"name": "other", "port": 9}]), Some(9)),
        (
            "no way to tell",
            json!({"name": "web", "port": 80, "targetPort": "x"}),
            json!([{"name": "a", "port": 1}, {"name": "b", "port": 2}]),
            None,
        ),
    ];
    for (name, service, slice, want) in cases {
        let plan = plan_of(&[one_ingress("a", "/", json!({}), json!([]))], service, slice, &[]);
        let set = plan.backends.values().next().unwrap().set.load();
        assert_eq!(set.endpoints.first().map(|e| e.addr.port()), want, "{name}");
    }
}

#[test]
fn an_ingress_finds_its_certificate_as_on_ingress_nginx() {
    use base64::Engine;
    use serde_json::json;
    let secret = |name: &str, dns: &str| -> Secret {
        let (crt, key) = hyperbyte_gateway::controller::ca::Ca::generate().unwrap().issue_server(&[dns.into()]).unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        serde_json::from_value(json!({"metadata": {"name": name, "namespace": "shop"}, "type": "kubernetes.io/tls",
            "data": {"tls.crt": b64(&crt), "tls.key": b64(&key)}}))
        .unwrap()
    };
    let secrets = [secret("wild", "*.example.com"), secret("other", "other.test")];
    let cases = [
        ("wildcard in tls.hosts", json!([{"hosts": ["*.example.com"], "secretName": "wild"}]), "app.example.com", true),
        ("tls without hosts", json!([{"secretName": "other"}, {"secretName": "wild"}]), "App.example.com", true),
        ("listed host", json!([{"hosts": ["app.example.com"], "secretName": "wild"}]), "app.example.com", true),
        ("two labels under the wildcard", json!([{"secretName": "wild"}]), "a.b.example.com", false),
        ("the bare domain", json!([{"secretName": "wild"}]), "example.com", false),
        ("a certificate for something else", json!([{"secretName": "other"}]), "app.example.com", false),
    ];
    for (name, tls, host, found) in cases {
        let plan = plan_of(&[one_ingress(host, "/", json!({}), tls)], json!({"port": 80}), json!([{"port": 80}]), &secrets);
        assert_eq!(plan.certs.contains_key(&host.to_lowercase()), found, "{name}: certificate");
        assert!(plan.cert_for(&host.to_lowercase()).is_some(), "{name}: at least a placeholder");
        assert!(plan.hosts[0].tls, "{name}: redirect to HTTPS");
    }
}

#[test]
fn one_pattern_makes_every_path_of_the_host_a_pattern() {
    use serde_json::json;
    let rewrite = |target: &str| json!({"nginx.ingress.kubernetes.io/rewrite-target": target});
    let hit = |ingresses: &[Ingress], path: &str| {
        let plan = plan_of(ingresses, json!({"port": 80}), json!([{"port": 80}]), &[]);
        match_request(&plan, "a", path).map(|m| (plan.hosts[m.host_idx].paths[m.path_idx.unwrap()].path_label.clone(), m.captures))
    };
    // rewrite-target alone is enough, without use-regex.
    let (_, captures) = hit(&[one_ingress("a", "/x(/|$)(.*)", rewrite("/$2"), json!([]))], "/x/foo/bar").unwrap();
    assert_eq!(captures[2], "foo/bar");
    // A longer plain path of another Ingress still comes before a catch-all pattern.
    let both = [one_ingress("a", "/(.*)", rewrite("/$1"), json!([])), one_ingress("a", "/api/v1", json!({}), json!([]))];
    assert_eq!(hit(&both, "/api/v1/users").unwrap().0, "/api/v1");
    assert_eq!(hit(&both, "/API/v1").unwrap().0, "/api/v1");
    assert_eq!(hit(&both, "/other").unwrap().0, "/(.*)");
    // An ImplementationSpecific path equal to its target rewrites nothing, so the host keeps
    // plain prefixes.
    let same = [one_ingress("a", "/foo", rewrite("/foo"), json!([]))];
    assert!(hit(&same, "/foobar").is_none() && hit(&same, "/foo/bar").is_some());
}

/// Ingresses `(namespace, created, rule host, tls)`, each with a certificate of its own in
/// Secret `cert`; returns whose certificate (`<namespace>.owner`) answers for `sni`.
fn certificate_owner(ingresses: &[(&str, &str, &str, serde_json::Value)], sni: &str) -> Option<String> {
    let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
    let mut objects: Vec<Ingress> = Vec::new();
    let mut secrets: Vec<Secret> = Vec::new();
    for (namespace, created, host, tls) in ingresses {
        objects.push(obj(serde_json::json!({
            "metadata": {"name": "web", "namespace": namespace, "creationTimestamp": created},
            "spec": {"ingressClassName": "nginx", "tls": tls, "rules": [{"host": host, "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
            ]}}]}
        })));
        // Everyone's certificate names the host: anyone can sign one themselves.
        let (crt, key) = ca.issue_server(&[format!("{namespace}.owner"), sni.to_string()]).unwrap();
        let data = |pem: &[u8]| openssl::base64::encode_block(pem);
        secrets.push(obj(serde_json::json!({
            "metadata": {"name": "cert", "namespace": namespace}, "data": {"tls.crt": data(&crt), "tls.key": data(&key)}
        })));
    }
    let view = ClusterView {
        ingresses: &objects,
        services: &[],
        slices: &[],
        secrets: &secrets,
        config: None,
        default_secret: None,
        gateway_classes: &[],
        gateways: &[],
        http_routes: &[],
        grants: &[],
        namespaces: &[],
    };
    let cert = compile(&WatchConfig::default(), &view).plan.cert_for(sni)?;
    let names = cert.leaf.subject_alt_names().unwrap();
    names.iter().filter_map(|n| n.dnsname()).find_map(|n| n.strip_suffix(".owner").map(str::to_string))
}

#[test]
fn a_hosts_certificate_comes_from_its_oldest_ingress() {
    const OLD: &str = "2026-01-01T00:00:00Z";
    const NEW: &str = "2026-02-01T00:00:00Z";
    let tls = |host: &str| serde_json::json!([{"hosts": [host], "secretName": "cert"}]);
    let shop = ("shop", OLD, "shop.example", tls("shop.example"));
    for (case, other) in [
        ("same host", ("evil", NEW, "shop.example", tls("shop.example"))),
        ("a host it has no rule for", ("evil", NEW, "evil.example", tls("shop.example"))),
        ("no hosts named", ("evil", NEW, "shop.example", serde_json::json!([{"secretName": "cert"}]))),
        ("older, but without a rule for it", ("evil", "2025-01-01T00:00:00Z", "evil.example", tls("shop.example"))),
    ] {
        for order in [[shop.clone(), other.clone()], [other, shop.clone()]] {
            assert_eq!(certificate_owner(&order, "shop.example").as_deref(), Some("shop"), "{case}");
        }
    }
    // A wildcard's owner keeps the names under it that nobody has a rule for.
    let wild = ("shop", OLD, "*.shop.example", tls("*.shop.example"));
    let other = ("evil", NEW, "evil.example", tls("a.shop.example"));
    assert_eq!(certificate_owner(&[wild, other], "a.shop.example").as_deref(), Some("shop"));
    // Still served: a wildcard listed for a host under it, and a host without a rule or rival.
    let listed = ("shop", OLD, "a.shop.example", tls("*.shop.example"));
    assert_eq!(certificate_owner(&[listed], "a.shop.example").as_deref(), Some("shop"));
    let extra = ("shop", OLD, "other.example", tls("shop.example"));
    assert_eq!(certificate_owner(&[extra], "shop.example").as_deref(), Some("shop"));
}

/// Certificates without subject alternative names are known by their common name.
#[test]
fn a_certificate_covers_its_common_name() {
    use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::X509};
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "*.old.example").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let pem = cert.build().to_pem().unwrap();
    let cert = hyperbyte_gateway::plan::CertifiedKey::from_pem(&pem, &key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    for (host, covered) in [("a.old.example", true), ("a.b.old.example", false), ("old.example", false), ("a.new.example", false)] {
        assert_eq!(cert.covers(host), covered, "{host}");
    }
}

/// What worked before a host's owner decided its certificate still does: Ingresses of one
/// namespace may split a host's rule and certificate between them.
#[test]
fn one_namespace_may_list_a_certificate_apart_from_the_rule() {
    use serde_json::json;
    let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
    let ingress = |namespace: &str, year: u32, host: &str, tls: serde_json::Value| -> Ingress {
        obj(json!({
            "metadata": {"name": format!("i{year}"), "namespace": namespace, "creationTimestamp": format!("{year}-01-01T00:00:00Z")},
            "spec": {"ingressClassName": "nginx", "tls": tls, "rules": [{"host": host, "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}
        }))
    };
    let tls = |host: &str, secret: &str| json!({"hosts": [host], "secretName": secret});
    let secret = |namespace: &str, name: &str| -> Secret {
        let (crt, key) = ca.issue_server(&[format!("{namespace}.{name}")]).unwrap();
        let b64 = |pem: &[u8]| openssl::base64::encode_block(pem);
        obj(json!({"metadata": {"name": name, "namespace": namespace}, "data": {"tls.crt": b64(&crt), "tls.key": b64(&key)}}))
    };
    let secrets = [secret("shop", "own"), secret("shop", "wild"), secret("other", "own")];
    let served = |ingresses: &[Ingress], sni: &str| -> (Option<String>, Vec<String>) {
        let view = ClusterView {
            ingresses,
            services: &[],
            slices: &[],
            secrets: &secrets,
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        };
        let out = compile(&WatchConfig::default(), &view);
        let name = out.plan.cert_for(sni).and_then(|cert| Some(cert.leaf.subject_alt_names()?.get(0)?.dnsname()?.to_string()));
        (name, out.rejected)
    };
    let cases = [
        (
            "listed on a second Ingress",
            vec![ingress("shop", 2025, "a.x", json!(null)), ingress("shop", 2026, "z.x", json!([tls("a.x", "own")]))],
            "shop.own",
        ),
        ("names under the Ingress's wildcard rule", vec![ingress("shop", 2025, "*.x", json!([tls("a.x", "own")]))], "shop.own"),
        (
            "one of them with a certificate of its own",
            vec![ingress("shop", 2025, "*.x", json!([tls("*.x", "wild"), tls("a.x", "own")]))],
            "shop.own",
        ),
        ("a name written in capitals", vec![ingress("shop", 2025, "A.x", json!([tls("A.X", "own")]))], "shop.own"),
        (
            "the oldest rule's namespace, though another came later",
            vec![
                ingress("shop", 2024, "a.x", json!(null)),
                ingress("other", 2025, "a.x", json!(null)),
                ingress("shop", 2026, "z.x", json!([tls("a.x", "own")])),
            ],
            "shop.own",
        ),
        (
            "its own certificate before the wildcard's, on another Ingress",
            vec![
                ingress("shop", 2024, "*.x", json!([tls("*.x", "wild")])),
                ingress("shop", 2025, "a.x", json!([tls("*.x", "wild"), tls("a.x", "own")])),
            ],
            "shop.own",
        ),
        (
            "another namespace's rule for the wildcard",
            vec![ingress("other", 2025, "*.x", json!(null)), ingress("shop", 2026, "a.x", json!([tls("a.x", "own")]))],
            "shop.own",
        ),
    ];
    for (case, ingresses, want) in cases {
        let (name, rejected) = served(&ingresses, "a.x");
        assert_eq!(name.as_deref(), Some(want), "{case}");
        assert!(rejected.is_empty(), "{case}: {rejected:?}");
    }
    // Nor does a newer Ingress of another namespace win over a certificate the owner lists
    // apart, whichever of its Ingresses is older.
    for (rule, listed) in [(2024, 2025), (2025, 2024)] {
        let taken = [
            ingress("shop", rule, "a.x", json!(null)),
            ingress("shop", listed, "z.x", json!([tls("a.x", "own")])),
            ingress("other", 2026, "a.x", json!([tls("a.x", "own")])),
        ];
        let (name, rejected) = served(&taken, "a.x");
        assert_eq!(name.as_deref(), Some("shop.own"), "rule {rule}, listed {listed}");
        assert!(rejected.len() == 1 && rejected[0].contains("other/"), "{rejected:?}");
    }
    // Another namespace's is not used, and says so.
    let foreign = [ingress("shop", 2025, "a.x", json!(null)), ingress("other", 2026, "z.x", json!([tls("a.x", "own")]))];
    let (name, rejected) = served(&foreign, "a.x");
    assert_ne!(name.as_deref(), Some("other.own"));
    assert!(rejected.len() == 1 && rejected[0].contains("a.x") && rejected[0].contains("shop"), "{rejected:?}");
}

/// A route may bring the listener's certificate to hosts that have none, no others.
#[test]
fn an_http_route_does_not_replace_an_ingresss_certificate() {
    use hyperbyte_gateway::controller::gateway::{Gateway, GatewayClass, HTTPRoute};
    use serde_json::json;
    let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
    let secret = |namespace: &str| -> Secret {
        let (crt, key) = ca.issue_server(&[format!("{namespace}.owner")]).unwrap();
        let b64 = |pem: &[u8]| openssl::base64::encode_block(pem);
        obj(json!({"metadata": {"name": "cert", "namespace": namespace}, "data": {"tls.crt": b64(&crt), "tls.key": b64(&key)}}))
    };
    let ingress: Ingress = obj(json!({
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"ingressClassName": "nginx", "tls": [{"hosts": ["a.x"], "secretName": "cert"}], "rules": [{"host": "a.x"}]}
    }));
    let class: GatewayClass = obj(json!({"metadata": {"name": "hb"}, "spec": {"controllerName": "hyperbyte.cloud/ingress"}}));
    let gateway: Gateway = obj(json!({"metadata": {"name": "edge", "namespace": "gw"}, "spec": {"gatewayClassName": "hb", "listeners": [
        {"name": "https", "port": 443, "protocol": "HTTPS", "tls": {"certificateRefs": [{"name": "cert"}]},
         "allowedRoutes": {"namespaces": {"from": "All"}}}]}}));
    let route: HTTPRoute = obj(json!({"metadata": {"name": "r", "namespace": "evil"}, "spec": {
        "parentRefs": [{"name": "edge", "namespace": "gw"}], "hostnames": ["a.x", "b.x"],
        "rules": [{"backendRefs": [{"name": "w", "port": 80}]}]}}));
    let view = ClusterView {
        ingresses: &[ingress],
        services: &[],
        slices: &[],
        secrets: &[secret("shop"), secret("gw")],
        config: None,
        default_secret: None,
        gateway_classes: &[class],
        gateways: &[gateway],
        http_routes: &[route],
        grants: &[],
        namespaces: &[],
    };
    let plan = compile(&WatchConfig::default(), &view).plan;
    for (host, owner) in [("a.x", "shop.owner"), ("b.x", "gw.owner")] {
        let cert = plan.certs.get(host).expect(host);
        assert_eq!(cert.leaf.subject_alt_names().unwrap()[0].dnsname(), Some(owner), "{host}");
    }
}

#[test]
fn the_configmaps_allow_list_applies_where_an_ingress_has_none() {
    use serde_json::json;
    let of = |ingress: serde_json::Value, config: serde_json::Value| {
        let config = obj(json!({"metadata": {"name": "c"}, "data": config}));
        let view = ClusterView {
            ingresses: &[one_ingress("a", "/", ingress, json!([]))],
            services: &[],
            slices: &[],
            secrets: &[],
            config: Some(&config),
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        };
        let out = compile(&WatchConfig::default(), &view);
        let rule = &out.plan.hosts[0].paths[0];
        (rule.whitelist.iter().map(ToString::to_string).collect::<Vec<_>>(), rule.denied, out.rejected)
    };
    let own = json!({"nginx.ingress.kubernetes.io/whitelist-source-range": "192.0.2.0/24"});
    let everyone = json!({"whitelist-source-range": "10.0.0.0/8"});
    assert_eq!(of(json!({}), everyone.clone()), (vec!["10.0.0.0/8".to_string()], false, vec![]));
    assert_eq!(of(own, everyone), (vec!["192.0.2.0/24".to_string()], false, vec![]));
    let (_, denied, rejected) = of(json!({}), json!({"whitelist-source-range": "nonsense"}));
    assert!(denied && rejected.len() == 1, "{rejected:?}");
    for (key, shut) in [("denylist-source-range", true), ("block-cidrs", false), ("global-auth-url", true)] {
        let (_, denied, rejected) = of(json!({}), json!({key: "x"}));
        assert!(rejected.len() == 1 && rejected[0].contains(key) && denied == shut, "{key}: {rejected:?}");
    }
}

/// `--default-ssl-certificate` answers for names without a certificate of their own.
#[test]
fn the_default_certificate_answers_for_unknown_names() {
    use serde_json::json;
    let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
    let secret = |name: &str| -> Secret {
        let (crt, key) = ca.issue_server(&[format!("{name}.owner")]).unwrap();
        let b64 = |pem: &[u8]| openssl::base64::encode_block(pem);
        obj(json!({"metadata": {"name": name, "namespace": "shop"}, "data": {"tls.crt": b64(&crt), "tls.key": b64(&key)}}))
    };
    let (own, default) = (secret("own"), secret("default"));
    let view = ClusterView {
        ingresses: &[one_ingress("a", "/", json!({}), json!([{"hosts": ["a"], "secretName": "own"}]))],
        services: &[],
        slices: &[],
        secrets: &[own],
        config: None,
        default_secret: Some(&default),
        gateway_classes: &[],
        gateways: &[],
        http_routes: &[],
        grants: &[],
        namespaces: &[],
    };
    let plan = compile(&WatchConfig::default(), &view).plan;
    for (name, owner) in [("a", "own.owner"), ("unknown", "default.owner"), ("", "default.owner")] {
        let cert = plan.cert_for(name).unwrap();
        assert_eq!(cert.leaf.subject_alt_names().unwrap()[0].dnsname(), Some(owner), "{name:?}");
    }
}

/// As ingress-nginx chooses: `ingressClassName`, else the old annotation, which cert-manager
/// still writes on the Ingresses that answer its challenges. With
/// `--watch-ingress-without-class` also those that name no class in either way.
#[test]
fn an_ingress_is_chosen_by_its_class_or_the_old_annotation() {
    use serde_json::json;
    for (class, old, served, without_class) in [
        (Some("nginx"), None, true, true),
        (Some("other"), None, false, false),
        (None, Some("nginx"), true, true),
        (None, Some("other"), false, false),
        (None, None, false, true),
        // The field has the last word.
        (Some("nginx"), Some("other"), true, true),
        (Some("other"), Some("nginx"), false, false),
    ] {
        let mut ingress = json!({"metadata": {"name": "i", "namespace": "shop"}, "spec": {"rules": [{"host": "a"}]}});
        if let Some(class) = class {
            ingress["spec"]["ingressClassName"] = json!(class);
        }
        if let Some(old) = old {
            ingress["metadata"]["annotations"] = json!({"kubernetes.io/ingress.class": old});
        }
        let view = ClusterView {
            ingresses: &[obj(ingress)],
            services: &[],
            slices: &[],
            secrets: &[],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        };
        for (watch_without_class, want) in [(false, served), (true, without_class)] {
            let plan = compile(&WatchConfig { watch_without_class, ..WatchConfig::default() }, &view).plan;
            assert_eq!(!plan.hosts.is_empty(), want, "class {class:?}, annotation {old:?}, without class {watch_without_class}");
        }
    }
}

/// Beside ingress-nginx, its Ingresses are its business.
#[test]
fn another_controllers_snippets_are_not_reported() {
    use serde_json::json;
    for (class, reported) in [("nginx", 1), ("other", 0)] {
        let view = ClusterView {
            ingresses: &[obj(json!({
                "metadata": {"name": "i", "namespace": "shop",
                    "annotations": {"nginx.ingress.kubernetes.io/configuration-snippet": "deny all;"}},
                "spec": {"ingressClassName": class, "rules": [{"host": "a"}]}
            }))],
            services: &[],
            slices: &[],
            secrets: &[],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        };
        assert_eq!(compile(&WatchConfig::default(), &view).rejected.len(), reported, "class {class}");
    }
}

/// The same Secret is parsed once; a changed one is not mistaken for the old one, and a
/// certificate with another's key is not used.
#[test]
fn certificates_are_kept_between_compiles_and_follow_their_secrets() {
    use base64::Engine;
    use serde_json::json;
    let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
    let issue = || ca.issue_server(&["a.test".into()]).unwrap();
    let (first, second) = (issue(), issue());
    let plan = |crt: &[u8], key: &[u8]| {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let view = ClusterView {
            ingresses: &[obj(json!({
                "metadata": {"name": "i", "namespace": "shop"},
                "spec": {"ingressClassName": "nginx", "tls": [{"hosts": ["a.test"], "secretName": "t"}], "rules": [{"host": "a.test"}]}
            }))],
            services: &[],
            slices: &[],
            secrets: &[obj(json!({"metadata": {"name": "t", "namespace": "shop"}, "data": {"tls.crt": b64(crt), "tls.key": b64(key)}}))],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        };
        compile(&WatchConfig::default(), &view).plan
    };
    let (one, again, renewed) = (plan(&first.0, &first.1), plan(&first.0, &first.1), plan(&second.0, &second.1));
    assert!(std::sync::Arc::ptr_eq(&one.certs["a.test"], &again.certs["a.test"]), "parsed once");
    let der = |plan: &Plan| plan.certs["a.test"].leaf.to_der().unwrap();
    assert_ne!(der(&one), der(&renewed));
    assert!(plan(&first.0, &second.1).certs.is_empty(), "the key of another certificate");
}
