//! Redirects that an Ingress asks for, and hosts by other names, however the client connects.

use serde_json::{json, Value};

mod support;
use support::stack::{tls_connect, Ask, Stack, Via, EVERY_WAY};
use support::*;

fn ingress(name: &str, host: &str, path: &str, annotations: Value) -> Value {
    let annotations: serde_json::Map<_, _> =
        annotations.as_object().unwrap().iter().map(|(k, v)| (format!("nginx.ingress.kubernetes.io/{k}"), v.clone())).collect();
    json!({"metadata": {"name": name, "namespace": "shop", "annotations": annotations},
        "spec": {"ingressClassName": "nginx", "rules": [{"host": host, "http": {"paths": [
            {"path": path, "pathType": "ImplementationSpecific", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}})
}

fn start(ingresses: Value, origin: &RecordingOrigin, config: Value, secrets: Value) -> Stack {
    Stack::start(plan_with(ingresses, origin.addr(), config, secrets))
}

#[test]
fn a_route_can_lead_elsewhere() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let cases = [
        (json!({"permanent-redirect": "https://new.example/x"}), 301, "https://new.example/x"),
        (json!({"permanent-redirect": "https://new.example", "permanent-redirect-code": "308"}), 308, "https://new.example"),
        (json!({"permanent-redirect": "https://new.example", "permanent-redirect-code": "200"}), 301, "https://new.example"),
        (json!({"temporal-redirect": "http://new.example/"}), 302, "http://new.example/"),
        (json!({"temporal-redirect": "http://new.example/", "temporal-redirect-code": "307"}), 307, "http://new.example/"),
        (json!({"temporal-redirect": "http://t.example/", "permanent-redirect": "http://p.example/"}), 302, "http://t.example/"),
        (json!({"permanent-redirect": "https://new.example$request_uri"}), 301, "https://new.example/old/a%0Db?q=1"),
        (json!({"permanent-redirect": "https://$host/new?from=$arg_q"}), 301, "https://HOST/new?from=1"),
        // What is decoded for matching must not end the header.
        (json!({"permanent-redirect": "https://new.example$uri"}), 301, "https://new.example/old/a%0Db"),
        (json!({"permanent-redirect": "https://new.example/$1", "use-regex": "true"}), 301, "https://new.example/a%0Db"),
        // A path is one of the same host.
        (json!({"permanent-redirect": "/new?a=1"}), 301, "SCHEME://HOST/new?a=1"),
        (json!({"temporal-redirect": "/new", "relative-redirects": "true"}), 302, "/new"),
        // Nobody is asked for a password on the way out.
        (json!({"permanent-redirect": "https://new.example/", "whitelist-source-range": "192.0.2.1"}), 301, "https://new.example/"),
        (json!({"permanent-redirect": "https://new.example/", "force-ssl-redirect": "true"}), 301, "https://new.example/"),
    ];
    let host = |i: usize| format!("r{i}.example");
    let list: Vec<_> = cases.iter().enumerate().map(|(i, (a, ..))| ingress(&format!("r{i}"), &host(i), "/old/(.*)", a.clone())).collect();
    // Without a pattern the path is not one.
    let list: Vec<_> = list
        .into_iter()
        .zip(&cases)
        .map(|(mut ing, (a, ..))| {
            if a.get("use-regex").is_none() {
                ing["spec"]["rules"][0]["http"]["paths"][0]["path"] = json!("/");
            }
            ing
        })
        .collect();
    let stack = start(json!(list), &origin, json!({}), json!([]));
    for via in EVERY_WAY {
        for (i, (annotations, status, to)) in cases.iter().enumerate() {
            let answer = stack.ask(via, Ask::new("GET", "/old/a%0Db?q=1").host(&format!("{}:81", host(i))));
            let to = to.replace("HOST", &host(i)).replace("SCHEME", if via == Via::Http { "http" } else { "https" });
            assert_eq!((answer.status(), answer.header("location")), (*status, Some(to.as_str())), "{via:?} {annotations}");
        }
    }
    assert_eq!(origin.received(), b"");
}

#[test]
fn a_redirect_that_cannot_be_followed_is_not_served_as_something_else() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let list = json!([
        ingress("a", "a", "/", json!({"permanent-redirect": "https://new.example/$geoip_city"})),
        ingress("b", "b", "/", json!({"permanent-redirect": "https://$arg_to/"})),
        // As on ingress-nginx: this is no redirect.
        ingress("c", "c", "/", json!({"permanent-redirect": "ftp://a/"})),
    ]);
    let stack = start(list, &origin, json!({}), json!([]));
    for via in EVERY_WAY {
        for (host, want) in [("a", 503), ("b", 503), ("c", 200)] {
            assert_eq!(stack.ask(via, Ask::new("GET", "/?to=evil.example").host(host)).status(), want, "{via:?} {host}");
        }
    }
}

#[test]
fn with_and_without_www() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let on = json!({"from-to-www-redirect": "true"});
    let list = json!([
        ingress("bare", "bare.example", "/", on.clone()),
        ingress("www", "www.site.example", "/", on.clone()),
        ingress("both", "both.example", "/", on.clone()),
        ingress("both-www", "www.both.example", "/", json!({})),
        ingress("wild", "*.wild.example", "/", on),
        ingress("any", "", "/", json!({})),
    ]);
    let (default, moved) = (json!({}), json!({"http-redirect-code": "301"}));
    for (config, code) in [(default, 308), (moved, 301)] {
        let stack = start(list.clone(), &origin, config, json!([]));
        for via in EVERY_WAY {
            let scheme = if via == Via::Http { "http" } else { "https" };
            for (from, to) in
                [("www.bare.example", "bare.example"), ("WWW.Bare.example:8080", "bare.example"), ("site.example", "www.site.example")]
            {
                let answer = stack.ask(via, Ask::new("GET", "/a/?b=1").host(from));
                let location = format!("{scheme}://{to}/a/?b=1");
                assert_eq!((answer.status(), answer.header("location")), (code, Some(location.as_str())), "{via:?} {from}");
            }
            for host in ["bare.example", "www.site.example", "both.example", "www.both.example", "x.wild.example", "other.example"] {
                assert_eq!(stack.ask(via, Ask::new("GET", "/a/").host(host)).status(), 200, "{via:?} {host}");
            }
        }
    }
}

#[test]
fn the_configmap_sets_the_code_and_forces_https() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let list = json!([ingress("i", "a", "/", json!({})), ingress("o", "o", "/", json!({"force-ssl-redirect": "false"}))]);
    for (code, want) in [("307", 307), ("302", 302), ("200", 308)] {
        let stack = start(list.clone(), &origin, json!({"force-ssl-redirect": "true", "http-redirect-code": code}), json!([]));
        assert_eq!(stack.get(Via::Http, "/").status(), want);
        assert_eq!(stack.ask(Via::Http, Ask::new("GET", "/").host("o")).status(), 200, "its own setting counts");
        assert_eq!(stack.get(Via::Https, "/").status(), 200);
    }
    let list = json!([ingress("i", "a", "/", json!({"permanent-redirect": "/x"}))]);
    let stack = start(list, &origin, json!({"relative-redirects": "true"}), json!([]));
    assert_eq!(stack.get(Via::Http, "/").header("location"), Some("/x"));
}

#[test]
fn a_host_answers_to_its_aliases() {
    let origin = RecordingOrigin::with_handler(|_, request, sock| {
        use std::io::Write;
        let path = text(request).split(' ').nth(1).unwrap().to_string();
        sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}", path.len()).as_bytes()).is_ok()
    });
    let aliases = "other.example, *.many.example,~^v\\d+\\.example$, taken.example,shop.*,~(";
    let list = json!([
        ingress("main", "main.example", "/", json!({"server-alias": aliases, "app-root": "/main"})),
        ingress("taken", "taken.example", "/", json!({"app-root": "/taken"})),
        // The first has it.
        ingress("z", "late.example", "/", json!({"server-alias": "other.example", "app-root": "/late"})),
    ]);
    let stack = start(list, &origin, json!({}), json!([]));
    for via in EVERY_WAY {
        for (host, root) in [
            ("main.example", "/main"),
            ("other.example", "/main"),
            ("OTHER.example:80", "/main"),
            ("a.many.example", "/main"),
            ("a.b.many.example", "/main"),
            ("v12.example", "/main"),
            ("shop.anything", "/main"),
            ("taken.example", "/taken"),
            ("late.example", "/late"),
        ] {
            let answer = stack.ask(via, Ask::new("GET", "/").host(host));
            assert!(answer.header("location").is_some_and(|to| to.ends_with(root)), "{via:?} {host}: {answer:?}");
        }
        for host in ["many.example", "v.example", "xv12.example", "anything.shop"] {
            assert_eq!(stack.ask(via, Ask::new("GET", "/").host(host)).status(), 404, "{via:?} {host}");
        }
    }
}

/// An alias has its host's certificate; the other half of www/no-www only one that is valid for it.
#[test]
fn other_names_come_with_a_certificate() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
    let (crt, key) = ca.issue_server(&["main.example".into(), "www.main.example".into()]).unwrap();
    let b64 = |pem: &[u8]| openssl::base64::encode_block(pem);
    let secrets = json!([{"metadata": {"name": "crt", "namespace": "shop"}, "data": {"tls.crt": b64(&crt), "tls.key": b64(&key)}}]);
    let on = json!({"server-alias": "alias.example,*.many.example,~^v\\d$", "from-to-www-redirect": "true"});
    let mut list =
        json!([ingress("i", "main.example", "/", on.clone()), ingress("j", "lone.example", "/", json!({"from-to-www-redirect": "true"}))]);
    list[0]["spec"]["tls"] = json!([{"hosts": ["main.example"], "secretName": "crt"}]);
    let stack = start(list, &origin, json!({}), secrets);
    let main = openssl::x509::X509::from_pem(&crt).unwrap();
    for (name, ours) in [
        ("main.example", true),
        ("www.main.example", true),
        ("alias.example", true),
        ("x.many.example", true),
        ("v1", true),
        ("www.lone.example", false),
        ("other.example", false),
    ] {
        let tls = tls_connect(stack.https, name, b"\x08http/1.1");
        assert_eq!(tls.ssl().peer_certificate().unwrap() == main, ours, "{name}");
    }
    // The alias is the same host, so it is redirected to HTTPS as well, under its own name.
    let answer = stack.ask(Via::Http, Ask::new("GET", "/x").host("alias.example"));
    assert_eq!((answer.status(), answer.header("location")), (308, Some("https://alias.example/x")));
}
