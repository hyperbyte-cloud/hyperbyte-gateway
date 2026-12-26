//! Who gets in: a login service, address lists, client certificates and passwords, alone and
//! together, however the client connects.

use std::sync::OnceLock;

use openssl::asn1::Asn1Time;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use serde_json::{json, Value};

mod support;
use support::stack::{tls_connect_as, Ask, Identity, Stack, Via, EVERY_WAY};
use support::*;

/// An Ingress for `/` on these hosts.
fn ingress(name: &str, hosts: &[&str], annotations: Value) -> Value {
    at(name, hosts, "/", annotations)
}

fn at(name: &str, hosts: &[&str], path: &str, annotations: Value) -> Value {
    let annotations: serde_json::Map<_, _> =
        annotations.as_object().unwrap().iter().map(|(k, v)| (format!("nginx.ingress.kubernetes.io/{k}"), v.clone())).collect();
    let backend = json!({"service": {"name": "web", "port": {"number": 80}}});
    let rules: Vec<_> = hosts
        .iter()
        .map(|host| json!({"host": host, "http": {"paths": [{"path": path, "pathType": "Prefix", "backend": backend}]}}))
        .collect();
    json!({"metadata": {"name": name, "namespace": "shop", "annotations": annotations}, "spec": {"ingressClassName": "nginx", "rules": rules}})
}

fn start(ingresses: Value, origin: &RecordingOrigin, config: Value, secrets: Value) -> Stack {
    let mut plan = plan_with(ingresses, origin.addr(), config, secrets);
    plan.local_services = true;
    Stack::start(plan)
}

/// Knows whom to let in by the path it is asked at, and says so in the ways services do.
fn login_service() -> RecordingOrigin {
    RecordingOrigin::with_handler(|_, request, sock| {
        use std::io::Write;
        let head = text(request);
        let token = head.lines().find_map(|l| l.strip_prefix("x-token: ")).unwrap_or("none").to_string();
        let (status, more) = match token.as_str() {
            "good" => ("200 OK", "X-User: ann\r\nX-User: twice\r\nSet-Cookie: session=1\r\nX-Secret: hidden\r\n"),
            "nameless" => ("204 No Content", ""),
            "bad" => ("403 Forbidden", "Set-Cookie: session=0\r\n"),
            "moved" => ("302 Found", "Location: http://elsewhere/\r\n"),
            "broken" => ("503 Service Unavailable", ""),
            _ => ("401 Unauthorized", "WWW-Authenticate: Bearer realm=\"svc\"\r\nSet-Cookie: csrf=1\r\n"),
        };
        let body = if token == "nameless" { "" } else { "Content-Length: 2\r\n\r\nno" };
        let end = if body.is_empty() { "\r\n" } else { body };
        sock.write_all(format!("HTTP/1.1 {status}\r\n{more}{end}").as_bytes()).is_ok()
    })
}

fn since(origin: &RecordingOrigin, before: usize) -> String {
    text(&origin.received()[before..]).to_lowercase()
}

#[test]
fn a_service_decides_who_gets_in() {
    let (origin, service) = (RecordingOrigin::start(vec![OK2.to_vec()]), login_service());
    let url = format!("http://{}/check?from=$host", service.addr());
    let stack = start(
        json!([ingress("i", &["a"], json!({"auth-url": url, "auth-response-headers": "X-User, X-Groups"}))]),
        &origin,
        json!({}),
        json!([]),
    );
    for via in EVERY_WAY {
        let ask = |token: &str| {
            let ask = Ask::new("POST", "/x?y=1").header("x-token", token).header("x-user", "eve").header("x-groups", "admin");
            stack.ask(via, ask.header("x-original-url", "http://forged/").header("x-original-uri", "/forged").body("payload"))
        };
        let (backend, asked) = (origin.received().len(), service.received().len());
        let answer = ask("good");
        assert_eq!(answer.status(), 200, "{via:?}");
        assert_eq!(answer.header("set-cookie"), Some("session=1"), "{via:?}");
        let seen = since(&origin, backend);
        assert!(seen.contains("x-user: ann\r\n") && seen.ends_with("payload"), "{via:?} {seen}");
        for never in ["eve", "x-groups", "hidden"] {
            assert!(!seen.contains(never), "{via:?} {never}: {seen}");
        }
        let question = since(&service, asked);
        let scheme = if via == Via::Http { "http" } else { "https" };
        assert!(question.starts_with("get /check?from=a http/1.1\r\n"), "{via:?} {question}");
        for line in [
            &format!("host: {}", service.addr().ip()),
            &format!("x-original-url: {scheme}://a/x?y=1"),
            "x-original-method: post",
            "x-sent-from: nginx-ingress-controller",
            "x-real-ip: 127.0.0.1",
            "x-forwarded-for: 127.0.0.1",
            "x-auth-request-redirect: /x?y=1",
            "x-token: good",
        ] {
            assert_eq!(question.matches(&format!("\r\n{line}\r\n")).count(), 1, "{via:?} {line}: {question}");
        }
        for never in ["content-length", "transfer-encoding", "payload", "forged", "x-forwarded-proto", "x-hb-"] {
            assert!(!question.contains(never), "{via:?} {never}: {question}");
        }

        let backend = origin.received().len();
        assert_eq!(ask("nameless").status(), 200, "{via:?}");
        let seen = since(&origin, backend);
        assert!(!seen.contains("x-user") && !seen.contains("x-groups"), "the client is not to say it: {seen}");

        let backend = origin.received().len();
        let answer = ask("none");
        assert_eq!((answer.status(), answer.header("www-authenticate")), (401, Some("Bearer realm=\"svc\"")), "{via:?}");
        assert_eq!(answer.header("set-cookie"), None, "{via:?}");
        assert_eq!(ask("bad").status(), 403, "{via:?}");
        for token in ["moved", "broken"] {
            assert_eq!(ask(token).status(), 500, "{via:?} {token}");
        }
        assert_eq!(origin.received().len(), backend, "{via:?}: nothing of it reached the backend");
    }
}

#[test]
fn nobody_gets_in_past_a_service_that_is_gone() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = |addr: std::net::SocketAddr| format!("http://{addr}/");
    let stack = start(
        json!([
            ingress("gone", &["gone"], json!({"auth-url": url(gone)})),
            ingress("silent", &["silent"], json!({"auth-url": url(silent.local_addr().unwrap()), "proxy-read-timeout": "1"})),
            ingress("invalid", &["invalid"], json!({"auth-url": "http://$http_x_service/"})),
        ]),
        &origin,
        json!({}),
        json!([]),
    );
    for via in EVERY_WAY {
        for (host, status) in [("gone", 500), ("silent", 500), ("invalid", 503)] {
            assert_eq!(stack.ask(via, Ask::new("GET", "/").host(host)).status(), status, "{via:?} {host}");
        }
    }
    assert_eq!(origin.received(), b"");
}

/// Else `auth-url` would open the gateway's own ports and the cloud's metadata service.
#[test]
fn a_service_is_not_looked_for_in_the_gateway_itself() {
    let (origin, service) = (RecordingOrigin::start(vec![OK2.to_vec()]), login_service());
    let annotations = json!({"auth-url": format!("http://{}/", service.addr())});
    let stack = Stack::start(plan_for(json!([ingress("i", &["a"], annotations)]), origin.addr(), json!({})));
    for via in EVERY_WAY {
        assert_eq!(stack.ask(via, Ask::new("GET", "/").header("x-token", "good")).status(), 500, "{via:?}");
    }
    assert_eq!(service.received(), b"");
}

#[test]
fn who_has_to_sign_in_is_sent_there() {
    let (origin, service) = (RecordingOrigin::start(vec![OK2.to_vec()]), login_service());
    let url = format!("http://{}/", service.addr());
    let signin = json!({"auth-url": url, "auth-signin": "https://$host/start?x=1", "auth-method": "HEAD", "auth-request-redirect": "https://$host/back"});
    let always = json!({"auth-url": url, "auth-always-set-cookie": "true"});
    let stack = start(json!([ingress("s", &["a"], signin), ingress("c", &["c"], always)]), &origin, json!({}), json!([]));
    for via in EVERY_WAY {
        let asked = service.received().len();
        let answer = stack.get(via, "/x?a=1&b=2");
        let scheme = if via == Via::Http { "http" } else { "https" };
        let location = format!("https://a/start?x=1&rd={scheme}://a%2Fx%3Fa%3D1%26b%3D2");
        assert_eq!((answer.status(), answer.header("location")), (302, Some(location.as_str())), "{via:?}");
        assert_eq!(answer.header("set-cookie"), Some("csrf=1"), "{via:?}");
        let question = since(&service, asked);
        assert!(question.starts_with("head / "), "{question}");
        assert!(question.contains("\r\nx-auth-request-redirect: https://a/back\r\n"), "{question}");
        assert!(question.contains("\r\nx-original-uri: /x?a=1&b=2\r\n"), "{question}");
        for token in ["none", "bad"] {
            let answer = stack.ask(via, Ask::new("GET", "/").host("c").header("x-token", token));
            assert!(answer.header("set-cookie").is_some(), "{via:?} {token}: {answer:?}");
        }
    }
}

#[test]
fn the_configmaps_service_guards_everybody_else() {
    let (origin, service) = (RecordingOrigin::start(vec![OK2.to_vec()]), login_service());
    let stack = start(
        json!([
            ingress("plain", &["a"], json!({})),
            ingress("exempt", &["exempt"], json!({"enable-global-auth": "false"})),
            at("challenge", &["a"], "/.well-known/acme-challenge/token", json!({})),
        ]),
        &origin,
        json!({"global-auth-url": format!("http://{}/", service.addr()), "global-auth-response-headers": "X-User"}),
        json!([]),
    );
    for via in EVERY_WAY {
        assert_eq!(stack.get(via, "/").status(), 401, "{via:?}");
        assert_eq!(stack.ask(via, Ask::new("GET", "/").header("x-token", "good")).status(), 200, "{via:?}");
        assert_eq!(stack.ask(via, Ask::new("GET", "/").host("exempt")).status(), 200, "{via:?}");
        assert_eq!(stack.get(via, "/.well-known/acme-challenge/token").status(), 200, "{via:?}");
        assert_eq!(stack.get(via, "/.well-known/acme-challenge/../../x").status(), 401, "{via:?}");
    }
}

const ANN: &str = "Basic YW5uOnNlY3JldA==";

fn users(secret_type: &str) -> Value {
    let data = if secret_type == "auth-map" { json!({"ann": "c2VjcmV0", "nobody": ""}) } else { json!({"auth": "YW5uOnNlY3JldA=="}) };
    json!([{"metadata": {"name": "users", "namespace": "shop"}, "data": data}])
}

#[test]
fn address_password_and_service_add_up() {
    let (origin, service) = (RecordingOrigin::start(vec![OK2.to_vec()]), login_service());
    let basic = [("auth-type", "basic".to_string()), ("auth-secret", "users".into()), ("auth-secret-type", "auth-map".into())];
    let url = [("auth-url", format!("http://{}/", service.addr())), ("auth-response-headers", "X-User".into())];
    let here = [("whitelist-source-range", "127.0.0.0/8".to_string())];
    let away = [("whitelist-source-range", "10.0.0.0/8".to_string())];
    let denied = [("denylist-source-range", "127.0.0.1".to_string())];
    let any = [("satisfy", "any".to_string())];
    // Host, its rules, and the status without anything, with a password, with a token, with both.
    type Rules<'a> = Vec<&'a [(&'a str, String)]>;
    let cases: Vec<(&str, Rules, [u16; 4])> = vec![
        ("map", vec![&basic], [401, 200, 401, 200]),
        ("denied", vec![&denied], [403; 4]),
        ("denied-any", vec![&denied, &any], [403; 4]),
        ("all", vec![&here, &basic, &url], [401, 401, 401, 200]),
        ("away", vec![&away, &basic, &url], [403; 4]),
        ("any-here", vec![&here, &basic, &url, &any], [200; 4]),
        ("any-away", vec![&away, &basic, &url, &any], [401, 200, 200, 200]),
        ("any-basic", vec![&away, &basic, &any], [401, 200, 401, 200]),
        ("any-denied", vec![&denied, &basic, &any], [401, 200, 401, 200]),
        ("any-url", vec![&away, &url, &any], [401, 401, 200, 200]),
    ];
    let ingresses: Vec<_> = cases
        .iter()
        .map(|(host, rules, _)| {
            ingress(host, &[host], Value::Object(rules.iter().copied().flatten().map(|(k, v)| (k.to_string(), json!(v))).collect()))
        })
        .collect();
    let stack = start(json!(ingresses), &origin, json!({}), users("auth-map"));
    for via in EVERY_WAY {
        for (host, _, wanted) in &cases {
            for (i, want) in wanted.iter().enumerate() {
                let mut ask = Ask::new("GET", "/").host(host);
                if i & 1 != 0 {
                    ask = ask.header("authorization", ANN);
                }
                if i & 2 != 0 {
                    ask = ask.header("x-token", "good");
                }
                assert_eq!(stack.ask(via, ask).status(), *want, "{via:?} {host} {i}");
            }
        }
        // Let in for another reason, the client is still not the one to say who it is.
        let before = origin.received().len();
        assert_eq!(stack.ask(via, Ask::new("GET", "/").host("any-here").header("x-user", "eve")).status(), 200, "{via:?}");
        assert!(!since(&origin, before).contains("eve"), "{via:?}");
        let nobody = Ask::new("GET", "/").host("map").header("authorization", "Basic bm9ib2R5Og==");
        assert_eq!(stack.ask(via, nobody).status(), 401, "{via:?}: an empty value is no password");
    }
}

#[test]
fn the_configmap_shuts_people_out_everywhere() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let start = |config| {
        start(
            json!([ingress("i", &["a"], json!({})), ingress("o", &["own"], json!({"denylist-source-range": "10.0.0.0/8"}))]),
            &origin,
            config,
            json!([]),
        )
    };
    let agents = start(json!({"block-user-agents": "~*bot, curl/8 , ~*(", "block-referers": "~spam\\.example"}));
    let nets = start(json!({"block-cidrs": "nonsense,127.0.0.0/8"}));
    let denied = start(json!({"denylist-source-range": "127.0.0.1"}));
    for via in EVERY_WAY {
        for (name, value, want) in [
            ("user-agent", "GoogleBot/2", 403),
            ("user-agent", "curl/8", 403),
            ("user-agent", "curl/8.1", 200),
            ("referer", "https://spam.example/", 403),
            ("referer", "https://ham.example/", 200),
        ] {
            assert_eq!(agents.ask(via, Ask::new("GET", "/").header(name, value)).status(), want, "{via:?} {value}");
        }
        assert_eq!(agents.get(via, "/").status(), 200, "{via:?}");
        assert_eq!(nets.get(via, "/").status(), 403, "{via:?}");
        assert_eq!(denied.get(via, "/").status(), 403, "{via:?}");
        assert_eq!(denied.ask(via, Ask::new("GET", "/").host("own")).status(), 200, "{via:?}: its own list counts instead");
    }
}

struct Issued(X509, PKey<Private>);

fn issue(name: &str, by: Option<&Issued>, ca: bool) -> Issued {
    use openssl::x509::extension::BasicConstraints;
    use openssl::x509::{X509Builder, X509NameBuilder};
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("O", "Example").unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let mut serial = openssl::bn::BigNum::new().unwrap();
    serial.rand(64, openssl::bn::MsbOption::MAYBE_ZERO, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap()).unwrap();
    b.set_subject_name(&subject).unwrap();
    b.set_issuer_name(by.map_or(&subject, |by| by.0.subject_name())).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(9).unwrap()).unwrap();
    b.set_pubkey(&key).unwrap();
    let mut basic = BasicConstraints::new();
    if ca {
        basic.ca();
    }
    b.append_extension(basic.critical().build().unwrap()).unwrap();
    b.sign(by.map_or(&key, |by| &by.1), openssl::hash::MessageDigest::sha256()).unwrap();
    Issued(b.build(), key)
}

struct People {
    ca: Issued,
    ann: Identity,
    /// Signed by a CA between.
    bob: Identity,
    /// Of somebody else's CA.
    eve: Identity,
}

fn people() -> &'static People {
    static PEOPLE: OnceLock<People> = OnceLock::new();
    PEOPLE.get_or_init(|| {
        let (ca, other) = (issue("ca", None, true), issue("other", None, true));
        let between = issue("between", Some(&ca), true);
        let (ann, bob, eve) = (issue("ann", Some(&ca), false), issue("bob", Some(&between), false), issue("eve", Some(&other), false));
        People { ca, ann: (vec![ann.0], ann.1), bob: (vec![bob.0, between.0], bob.1), eve: (vec![eve.0], eve.1) }
    })
}

fn cas() -> Value {
    let pem = openssl::base64::encode_block(&people().ca.0.to_pem().unwrap());
    json!([
        {"metadata": {"name": "ca", "namespace": "shop"}, "data": {"ca.crt": pem}},
        {"metadata": {"name": "crl", "namespace": "shop"}, "data": {"ca.crt": pem, "ca.crl": pem}},
    ])
}

#[test]
fn a_host_asks_for_certificates() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let with = |more: Value| {
        let mut all = json!({"auth-tls-secret": "shop/ca"});
        all.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        all
    };
    let stack = start(
        json!([
            ingress("on", &["on", "on2"], with(json!({"auth-tls-pass-certificate-to-upstream": "true"}))),
            at("on-too", &["on"], "/too", json!({})),
            ingress("deep", &["deep"], with(json!({"auth-tls-verify-depth": "2"}))),
            ingress("optional", &["optional"], with(json!({"auth-tls-verify-client": "optional"}))),
            ingress("no-ca", &["no-ca"], with(json!({"auth-tls-verify-client": "optional_no_ca"}))),
            ingress("off", &["off"], with(json!({"auth-tls-verify-client": "off"}))),
            ingress("ann", &["ann"], with(json!({"auth-tls-match-cn": "CN=ann"}))),
            ingress("page", &["page"], with(json!({"auth-tls-error-page": "https://help.example/"}))),
            ingress("gone", &["gone"], json!({"auth-tls-secret": "shop/none"})),
            ingress("crl", &["crl"], json!({"auth-tls-secret": "shop/crl"})),
            ingress("none", &["none"], json!({})),
        ]),
        &origin,
        json!({}),
        cas(),
    );
    let People { ann, bob, eve, .. } = people();
    let [ann, bob, eve] = [Some(ann), Some(bob), Some(eve)];
    for via in [Via::Https, Via::H2] {
        for (sni, host, who, want, told) in [
            ("on", "on", None, 400, ""),
            ("on", "on", eve, 400, ""),
            ("on", "on", bob, 200, "cn=bob"),
            ("on", "on", ann, 200, "ssl-client-verify: success\r\nssl-client-subject-dn: cn=ann,o=example\r\nssl-client-issuer-dn: cn=ca,o=example\r\nssl-client-cert: -----begin%20certificate-----%0a"),
            ("on2", "on2", ann, 200, "ssl-client-verify: success"),
            ("deep", "deep", bob, 200, "ssl-client-subject-dn: cn=bob,o=example"),
            ("optional", "optional", None, 200, "ssl-client-verify: none"),
            ("optional", "optional", ann, 200, "ssl-client-verify: success"),
            ("optional", "optional", eve, 400, ""),
            ("no-ca", "no-ca", eve, 200, "ssl-client-verify: failed:"),
            ("off", "off", eve, 200, "ssl-client-verify: none"),
            ("ann", "ann", ann, 200, "cn=ann"),
            ("ann", "ann", bob, 403, ""),
            ("gone", "gone", ann, 403, ""),
            ("crl", "crl", ann, 403, ""),
            // Whoever opened the connection for another host was not asked for this one's.
            ("none", "on", ann, 421, ""),
            ("optional", "on", ann, 421, ""),
            ("on", "none", ann, 200, ""),
        ] {
            let before = origin.received().len();
            let ask = Ask::new("GET", "/").host(host).sni(sni).identity(who.cloned());
            let ask = ask.header("ssl-client-verify", "FORGED").header("ssl-client-subject-dn", "FORGED").header("x-hb-cert-verify", "SUCCESS");
            let answer = stack.ask(via, ask);
            assert_eq!(answer.status(), want, "{via:?} {sni} {host}");
            let seen = since(&origin, before);
            assert!(want != 200 || seen.contains(told), "{via:?} {sni} {host}: {seen}");
            assert!(host == "none" || !seen.contains("forged"), "{via:?} {sni} {host}: {seen}");
        }
        assert_eq!(stack.ask(via, Ask::new("GET", "/too").host("on").sni("on")).status(), 400, "{via:?}: every path of the host");
        let answer = stack.ask(via, Ask::new("GET", "/").host("page").sni("page"));
        assert_eq!((answer.status(), answer.header("location")), (302, Some("https://help.example/")), "{via:?}");
    }
    for (host, want) in [("on", 400), ("optional", 200), ("off", 200), ("ann", 400), ("gone", 403), ("none", 200)] {
        let ask = Ask::new("GET", "/").host(host).header("x-hb-cert-verify", "SUCCESS").header("ssl-client-verify", "SUCCESS");
        let before = origin.received().len();
        assert_eq!(stack.ask(Via::Http, ask).status(), want, "{host} without TLS");
        assert!(host == "none" || !since(&origin, before).contains("success"), "{host}");
    }
}

/// The other engine has no connection to look at.
#[test]
fn certificates_are_told_of_on_the_way_through_both_engines() {
    let (origin, service) = (RecordingOrigin::start(vec![OK2.to_vec()]), login_service());
    let annotations = json!({"auth-tls-secret": "shop/ca", "auth-url": format!("http://{}/", service.addr())});
    let stack = start(json!([ingress("i", &["a"], annotations)]), &origin, json!({}), cas());
    for via in [Via::Https, Via::H2] {
        let (backend, asked) = (origin.received().len(), service.received().len());
        let ask = |who| stack.ask(via, Ask::new("GET", "/").header("x-token", "good").header("ssl-client-verify", "FORGED").identity(who));
        assert_eq!(ask(None).status(), 400, "{via:?}");
        assert_eq!(service.received().len(), asked, "{via:?}: nobody is asked about strangers");
        assert_eq!(ask(Some(people().ann.clone())).status(), 200, "{via:?}");
        for seen in [since(&origin, backend), since(&service, asked)] {
            assert_eq!(seen.matches("ssl-client-verify:").count(), 1, "{via:?} {seen}");
            assert!(
                seen.contains("ssl-client-verify: success\r\n") && seen.contains("cn=ann") && !seen.contains("x-hb-"),
                "{via:?} {seen}"
            );
        }
    }
}

/// A session from before knows nothing of a certificate, or only of half the chain.
#[test]
fn tls_sessions_do_not_get_in_the_way() {
    use std::io::{Read, Write};
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let stack = start(
        json!([ingress("i", &["a"], json!({"auth-tls-secret": "shop/ca"})), ingress("none", &["none"], json!({}))]),
        &origin,
        json!({}),
        cas(),
    );
    for version in [openssl::ssl::SslVersion::TLS1_2, openssl::ssl::SslVersion::TLS1_3] {
        for alpn in [&b"\x08http/1.1"[..], b"\x02h2"] {
            use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
            let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
            b.set_verify(SslVerifyMode::NONE);
            b.set_alpn_protos(alpn).unwrap();
            b.set_min_proto_version(Some(version)).unwrap();
            b.set_max_proto_version(Some(version)).unwrap();
            let (certs, key) = &people().bob;
            b.set_certificate(&certs[0]).unwrap();
            b.set_private_key(key).unwrap();
            b.add_extra_chain_cert(certs[1].clone()).unwrap();
            let connector = b.build();
            for host in ["none", "a"] {
                let mut session: Option<openssl::ssl::SslSession> = None;
                for turn in 0..3 {
                    let mut ssl = connector.configure().unwrap().verify_hostname(false).into_ssl(host).unwrap();
                    if let Some(session) = &session {
                        // SAFETY: the session comes from a connection of the same context.
                        unsafe { ssl.set_session(session) }.unwrap();
                    }
                    let mut tls = openssl::ssl::SslStream::new(ssl, connect(stack.https)).unwrap();
                    tls.connect().unwrap();
                    // TLS 1.3 sends its tickets with the first data, which is not read below for HTTP/2.
                    let resumes = host == "none" && turn > 0 && (version == openssl::ssl::SslVersion::TLS1_2 || alpn != b"\x02h2");
                    assert_eq!(tls.ssl().session_reused(), resumes, "{host} {version:?} {turn}");
                    if alpn != b"\x02h2" {
                        tls.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
                        let mut got = String::new();
                        let _ = tls.read_to_string(&mut got);
                        assert!(got.starts_with("HTTP/1.1 200"), "{version:?} {turn}: {got}");
                    }
                    session = tls.ssl().session().map(|s| s.to_owned());
                    // Or OpenSSL does not offer the session again.
                    let _ = tls.shutdown();
                }
            }
        }
    }
}

/// The engines may see a change of the configuration one after the other.
#[test]
fn an_engine_that_did_not_judge_the_certificate_does_not_vouch_for_it() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let plan = plan_with(json!([ingress("i", &["a"], json!({"auth-tls-secret": "shop/ca"}))]), origin.addr(), json!({}), cas());
    let path = temp_dir("access").join("handoff.sock");
    start_pingora_uds(plan, &path);
    for (said, want) in [("", "421"), ("X-Hb-Cert-Verify: SUCCESS\r\n", "200")] {
        use std::io::Write;
        let mut sock = std::os::unix::net::UnixStream::connect(&path).unwrap();
        let head = format!(
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-Hb-Client-Addr: 127.0.0.1\r\nX-Hb-Forwarded-Proto: https\r\n{said}\r\n"
        );
        sock.write_all(head.as_bytes()).unwrap();
        let mut got = String::new();
        std::io::Read::read_to_string(&mut sock, &mut got).unwrap();
        assert_eq!(got.get(9..12), Some(want), "{said}: {got}");
    }
}

/// After a refusal another certificate needs another connection.
#[test]
fn a_refused_certificate_ends_the_connection() {
    use std::io::{Read, Write};
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let stack = start(json!([ingress("i", &["a"], json!({"auth-tls-secret": "shop/ca"}))]), &origin, json!({}), cas());
    let mut tls = tls_connect_as(stack.https, "a", b"\x08http/1.1", None);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let mut got = String::new();
    tls.read_to_string(&mut got).unwrap();
    assert!(got.starts_with("HTTP/1.1 400") && got.contains("Connection: close"), "{got}");
}

#[test]
fn a_websocket_opens_once_the_service_agrees() {
    use std::io::{Read, Write};
    let service = login_service();
    let origin = RecordingOrigin::with_handler(|_, _, sock| {
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nhello").unwrap();
        let mut buf = [0; 4];
        sock.read_exact(&mut buf).unwrap();
        sock.write_all(&buf).is_ok() && false
    });
    let stack =
        start(json!([ingress("i", &["a"], json!({"auth-url": format!("http://{}/", service.addr())}))]), &origin, json!({}), json!([]));
    for (token, want) in [("good", "101"), ("none", "401")] {
        let mut sock = connect(stack.http);
        let ask = format!("GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Token: {token}\r\n\r\n");
        sock.write_all(ask.as_bytes()).unwrap();
        let mut got = Vec::new();
        let mut buf = [0; 1024];
        while !text(&got).contains("\r\n\r\n") || (want == "101" && !got.ends_with(b"hello")) {
            let n = sock.read(&mut buf).unwrap();
            assert!(n > 0, "{}", text(&got));
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&text(&got)[9..12], want);
        if want == "101" {
            sock.write_all(b"ping").unwrap();
            let mut back = [0; 4];
            sock.read_exact(&mut back).unwrap();
            assert_eq!(&back, b"ping");
        }
    }
    assert!(!text(&service.received()).to_lowercase().contains("upgrade"), "the service is not asked to switch protocols");
}

#[test]
fn certificates_can_be_renewed_without_tls() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let mut guarded = ingress("i", &["a"], json!({"auth-tls-secret": "shop/ca", "force-ssl-redirect": "true"}));
    guarded["spec"]["tls"] = json!([{"hosts": ["a"]}]);
    let stack = start(json!([guarded, at("challenge", &["a"], "/.well-known/acme-challenge/t", json!({}))]), &origin, json!({}), cas());
    assert_eq!(stack.get(Via::Http, "/").status(), 308);
    assert_eq!(stack.get(Via::Http, "/.well-known/acme-challenge/t").status(), 200);
}

/// Many at once, over kept connections, some of which the service closes: everybody gets the
/// answer to their own question.
#[test]
fn nobody_gets_in_on_somebody_elses_answer() {
    use std::io::Write;
    let service = RecordingOrigin::with_handler(|i, request, sock| {
        let head = text(request);
        let who = head.lines().find_map(|l| l.strip_prefix("x-who: ")).unwrap().to_string();
        let status = if who.ends_with('0') { "403 Forbidden" } else { "200 OK" };
        let last = i % 5 == 0;
        let close = if last { "Connection: close\r\n" } else { "" };
        let answer = format!("HTTP/1.1 {status}\r\nX-User: {who}\r\nSet-Cookie: who={who}\r\n{close}Content-Length: 3\r\n\r\nyes");
        // Some leave without saying that they will.
        sock.write_all(answer.as_bytes()).is_ok() && !last && i % 7 != 0
    });
    let origin = RecordingOrigin::with_handler(|_, request, sock| {
        let head = text(request).to_lowercase();
        let users: Vec<_> = head.lines().filter_map(|l| l.strip_prefix("x-user: ")).collect();
        let body = users.join(",");
        sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).is_ok()
    });
    let annotations = json!({"auth-url": format!("http://{}/", service.addr()), "auth-response-headers": "X-User"});
    let stack = start(json!([ingress("i", &["a"], annotations)]), &origin, json!({}), json!([]));
    std::thread::scope(|scope| {
        for client in 0..12 {
            let stack = &stack;
            scope.spawn(move || {
                for n in 0..60 {
                    let who = format!("{client}-{n}");
                    let via = EVERY_WAY[n % 3];
                    let answer = stack.ask(via, Ask::new("POST", "/").header("x-who", &who).header("x-user", "eve").body("x"));
                    if who.ends_with('0') {
                        assert_eq!(answer.status(), 403, "{via:?} {who}");
                    } else {
                        assert_eq!((answer.status(), answer.text()), (200, who.clone()), "{via:?}");
                        assert_eq!(answer.header("set-cookie"), Some(format!("who={who}").as_str()), "{via:?}");
                    }
                }
            });
        }
    });
    assert!(service.connections() < 720, "connections are kept: {}", service.connections());
}
