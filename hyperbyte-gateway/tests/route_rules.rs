//! A route's rules hold whichever engine serves the request, and through the handoff
//! between them.

mod support;

use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use hyperbyte_gateway::plan::{BackendHandle, BackendSet, LbPolicy, Plan, Protocol};
use hyperbyte_gateway::runtime::ServeOptions;
use serde_json::json;
use support::*;

const WAIT: Duration = Duration::from_secs(3);

/// One Ingress for host `a`; annotation names without their prefix.
fn ingress(path: &str, annotations: serde_json::Value, tls: bool) -> serde_json::Value {
    let annotations: serde_json::Map<_, _> = annotations
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| (format!("nginx.ingress.kubernetes.io/{name}"), value.clone()))
        .collect();
    let mut spec = json!({"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [{
        "path": path, "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]});
    if tls {
        spec["tls"] = json!([{"hosts": ["a"], "secretName": "s"}]);
    }
    json!([{"metadata": {"name": "i", "namespace": "shop", "annotations": annotations}, "spec": spec}])
}

fn with_users(ingresses: serde_json::Value, origin: std::net::SocketAddr, htpasswd: &str) -> Plan {
    let mut plan = plan_for_ingresses(ingresses.clone(), origin);
    let list: Vec<k8s_openapi::api::networking::v1::Ingress> = serde_json::from_value(ingresses).unwrap();
    hyperbyte_gateway::controller::apply_basic_auth(&mut plan, &list[0], hyperbyte_gateway::plan::BasicAuth::from_htpasswd(htpasswd));
    plan
}

fn get(target: &str, extra: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: a\r\n{extra}Connection: close\r\n\r\n").into_bytes()
}

/// The fast engine with its handoff to Pingora, both on the plan `make` builds.
fn start_both(name: &str, make: impl Fn() -> Plan) -> u16 {
    let sock = temp_dir(name).join("h1.sock");
    start_pingora_uds(make(), &sock);
    start_fast_with(make(), ServeOptions { handoff: Some(sock), ..Default::default() })
}

fn start_shared_pingora(plan: Arc<arc_swap::ArcSwap<Plan>>) -> u16 {
    let port = free_port();
    let mut server = pingora::server::Server::new(None).unwrap();
    server.bootstrap();
    let proxy = hyperbyte_gateway::runtime::IngressProxy { plan, access: None };
    let mut svc = pingora::proxy::http_proxy_service(&server.configuration, proxy);
    svc.add_tcp(&format!("127.0.0.1:{port}"));
    server.add_service(svc);
    thread::spawn(move || server.run_forever());
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    port
}

#[test]
fn encoded_line_breaks_never_reach_a_header() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let make = || plan_for_ingresses(ingress("/", json!({}), true), origin.addr());
    for port in [start_fast(make()), start_pingora(make())] {
        let resp = text(&exchange(port, &get("/%0d%0aSet-Cookie:%20evil=1?q=%0a", ""), WAIT));
        assert!(resp.starts_with("HTTP/1.1 308"), "{resp}");
        assert!(resp.contains("https://a/%0d%0aSet-Cookie:%20evil=1?q=%0a\r\n"), "the URL goes back as it came: {resp}");
        assert!(!resp.to_lowercase().contains("\nset-cookie"), "{resp}");
    }
}

#[test]
fn a_rewritten_path_is_encoded_again() {
    for pingora in [false, true] {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let plan = plan_for_ingresses(ingress("/x/([^/]+)", json!({"use-regex": "true", "rewrite-target": "/$1"}), false), origin.addr());
        let port = if pingora { start_pingora(plan) } else { start_fast(plan) };
        let resp = text(&exchange(port, &get("/x/a%20b%0d%0aX-Evil:%201?q=1", ""), WAIT));
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        let seen = origin.received_text();
        assert!(seen.starts_with("GET /a%20b%0D%0AX-Evil:%201?q=1 HTTP/1.1\r\n"), "{seen}");
    }
}

#[test]
fn https_backends_get_basic_auth_rewrites_and_body_limits() {
    let origin = TlsOrigin::start(&temp_dir("rules-origin"));
    let annotations = json!({"backend-protocol": "HTTPS", "auth-type": "basic", "auth-secret": "s", "use-regex": "true",
        "rewrite-target": "/$1", "proxy-body-size": "4m"});
    let port = start_both("rules-https", || with_users(ingress("/x/(.*)", annotations.clone(), false), origin.addr, "u:p"));

    let denied = text(&exchange(port, &get("/x/foo", ""), WAIT));
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");

    let size = 2_000_000;
    let mut post =
        format!("POST /x/foo HTTP/1.1\r\nHost: a\r\nAuthorization: Basic dTpw\r\nConnection: close\r\nContent-Length: {size}\r\n\r\n")
            .into_bytes();
    post.resize(post.len() + size, b'x');
    let ok = text(&exchange(port, &post, WAIT));
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let seen = origin.received_text();
    assert!(seen.starts_with("POST /foo HTTP/1.1\r\n"), "rewritten once: {}", &seen[..200]);
    assert!(!seen[..1000].to_lowercase().contains("authorization"), "the password stays here");
}

#[test]
fn an_https_backend_keeps_its_routes_read_timeout() {
    // Accepts and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let make = || {
        let mut plan = plan_for_ingresses(ingress("/", json!({"backend-protocol": "HTTPS", "proxy-read-timeout": "8"}), false), addr);
        plan.read_timeout = Duration::from_secs(1);
        plan
    };
    let port = start_both("rules-timeout", make);
    let got = text(&exchange(port, &get("/", ""), Duration::from_secs(4)));
    assert!(got.is_empty(), "the global 1 s must not end a route that allows 8 s: {got}");
}

#[test]
fn client_forwarded_for_is_replaced_by_both_engines() {
    for pingora in [false, true] {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let plan = hyperbyte_gateway::static_plan("a", "/", vec![origin.addr()], 443);
        let port = if pingora { start_pingora(plan) } else { start_fast(plan) };
        exchange(port, &get("/", "X-Forwarded-For: 6.6.6.6\r\n"), WAIT);
        let seen = origin.received_text().to_lowercase();
        assert!(seen.contains("x-forwarded-for: 127.0.0.1\r\n"), "{seen}");
        assert!(!seen.contains("6.6.6.6"), "{seen}");
    }
}

#[test]
fn least_conn_spreads_concurrent_requests() {
    let origins: Vec<_> = (0..3)
        .map(|_| {
            RecordingOrigin::with_handler(|_, _, sock| {
                thread::sleep(Duration::from_millis(600));
                sock.write_all(OK2).is_ok()
            })
        })
        .collect();
    let addrs = origins.iter().map(|o| o.addr()).collect();
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![origins[0].addr()], 443);
    let set = BackendSet::new("static/upstream", addrs, LbPolicy::LeastConn, Protocol::Http);
    plan.backends.insert("static/upstream".into(), BackendHandle::new(set));
    let port = start_fast(plan);
    let clients: Vec<_> = (0..12).map(|_| thread::spawn(move || exchange(port, &get("/", ""), WAIT))).collect();
    for client in clients {
        assert!(text(&client.join().unwrap()).starts_with("HTTP/1.1 200"));
    }
    assert_eq!(origins.iter().map(|o| o.connections()).collect::<Vec<_>>(), [4, 4, 4]);
}

#[test]
fn a_post_the_backend_received_is_not_sent_again() {
    // The second request on the kept-alive connection is read, then the connection closes.
    let origin = RecordingOrigin::with_handler(|i, _, sock| i != 1 && sock.write_all(OK2).is_ok());
    let port = start_fast(hyperbyte_gateway::static_plan("a", "/", vec![origin.addr()], 443));
    let (mut sock, mut pending) = (connect(port), Vec::new());
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    read_response(&mut sock, &mut pending);
    sock.write_all(b"POST /charge HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi").unwrap();
    let (head, _) = read_response(&mut sock, &mut pending);
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert_eq!(origin.received_text().matches("POST /charge").count(), 1);
}

#[test]
fn a_post_after_the_backend_closed_an_idle_connection_succeeds() {
    // Answers and closes without saying so, like a backend whose keep-alive timer fired.
    let origin = RecordingOrigin::with_handler(|_, _, sock| {
        let _ = sock.write_all(OK2);
        false
    });
    let port = start_fast(hyperbyte_gateway::static_plan("a", "/", vec![origin.addr()], 443));
    let (mut sock, mut pending) = (connect(port), Vec::new());
    for _ in 0..20 {
        sock.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi").unwrap();
        let (head, _) = read_response(&mut sock, &mut pending);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        // Long enough for the close to arrive on a busy machine: a POST that crosses it on
        // the wire cannot be sent again.
        thread::sleep(Duration::from_millis(30));
    }
}

#[test]
fn a_request_finishes_on_the_plan_it_started_on() {
    let origin = RecordingOrigin::with_handler(|i, _, sock| {
        if i == 0 {
            thread::sleep(Duration::from_millis(800));
        }
        sock.write_all(OK2).is_ok()
    });
    let make = |annotations| plan_for_ingresses(ingress("/", annotations, false), origin.addr());
    let shared = hyperbyte_gateway::share(make(json!({"limit-connections": "1"})));
    let port = start_shared_pingora(Arc::clone(&shared));
    let slow = thread::spawn(move || text(&exchange(port, &get("/", ""), WAIT)));
    thread::sleep(Duration::from_millis(300));
    // Another route now sits at the same index.
    shared.store(Arc::new(make(json!({"limit-connections": "1", "enable-cors": "true"}))));
    let first = slow.join().unwrap();
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(!first.to_lowercase().contains("access-control"), "the new route's headers are not for this request: {first}");
    let next = text(&exchange(port, &get("/", ""), WAIT));
    assert!(next.starts_with("HTTP/1.1 200"), "the old request took nothing from the new counter: {next}");
}

#[test]
fn passwords_are_asked_for_over_https_only() {
    let make =
        || with_users(ingress("/", json!({"auth-type": "basic", "enable-cors": "true"}), true), "127.0.0.1:1".parse().unwrap(), "u:p");
    for port in [start_fast(make()), start_pingora(make())] {
        let resp = text(&exchange(port, &get("/", ""), WAIT));
        assert!(resp.starts_with("HTTP/1.1 308"), "{resp}");
        // Browsers send preflights without credentials and follow no redirect for them.
        let preflight = text(&exchange(port, b"OPTIONS / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", WAIT));
        assert!(preflight.starts_with("HTTP/1.1 204"), "{preflight}");
    }
}

#[test]
fn access_control_that_cannot_be_enforced_is_503() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    for annotations in [
        json!({"auth-type": "basic", "auth-secret": "missing"}),
        json!({"auth-type": "basic"}),
        json!({"auth-type": "digest", "auth-secret": "s"}),
        json!({"whitelist-source-range": "127.0.0.1/33"}),
        json!({"whitelist-source-range": "127.0.0.0/8, nonsense"}),
    ] {
        let make = || plan_for_ingresses(ingress("/", annotations.clone(), false), origin.addr());
        for port in [start_fast(make()), start_pingora(make())] {
            let resp = text(&exchange(port, &get("/", ""), WAIT));
            assert!(resp.starts_with("HTTP/1.1 503"), "{annotations}: {resp}");
        }
    }
    assert_eq!(origin.connections(), 0);
    let single = plan_for_ingresses(ingress("/", json!({"whitelist-source-range": "127.0.0.1"}), false), origin.addr());
    let resp = text(&exchange(start_fast(single), &get("/", ""), WAIT));
    assert!(resp.starts_with("HTTP/1.1 200"), "a single address is a valid entry: {resp}");
}

#[test]
fn a_default_backend_obeys_its_ingress() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let list = json!([{"metadata": {"name": "i", "namespace": "shop", "annotations": {
            "nginx.ingress.kubernetes.io/whitelist-source-range": "10.0.0.0/8"}},
        "spec": {"ingressClassName": "nginx", "defaultBackend": {"service": {"name": "web", "port": {"number": 80}}}}}]);
    let resp = text(&exchange(start_fast(plan_for_ingresses(list, origin.addr())), &get("/any", ""), WAIT));
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
}

#[test]
fn bcrypt_logins_do_not_hold_up_other_requests() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let users = format!("u:{}", bcrypt::hash("p", 8).unwrap());
    let port = start_both("rules-bcrypt", || with_users(ingress("/", json!({"auth-type": "basic"}), false), origin.addr(), &users));
    let login = |credentials: &str| text(&exchange(port, &get("/", &format!("Authorization: Basic {credentials}\r\n")), WAIT * 5));
    for _ in 0..2 {
        assert!(login("dTpw").starts_with("HTTP/1.1 200"), "right password, hashed and then remembered");
    }
    assert!(login("dTp4").starts_with("HTTP/1.1 401"));

    let one = Instant::now();
    bcrypt::verify("x", &users[2..]).unwrap();
    let one = one.elapsed();
    let guesses: Vec<_> =
        (0..24).map(|_| thread::spawn(move || exchange(port, &get("/", "Authorization: Basic dTp4\r\n"), WAIT * 20))).collect();
    thread::sleep(Duration::from_millis(30));
    let start = Instant::now();
    let other = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: other\r\nConnection: close\r\n\r\n", WAIT * 20));
    let took = start.elapsed();
    assert!(other.starts_with("HTTP/1.1 404"), "{other}");
    assert!(took < one * 8, "waited {took:?} behind 24 hashes of {one:?} each");
    for guess in guesses {
        assert!(text(&guess.join().unwrap()).starts_with("HTTP/1.1 401"));
    }
}

#[test]
fn pingora_retries_a_kept_alive_connection_the_backend_closed() {
    // One endpoint. Every second request is read and then dropped, as when a keep-alive
    // timer fires just as the request arrives.
    let origin = RecordingOrigin::with_handler(|i, _, sock| i % 2 == 0 && sock.write_all(OK2).is_ok());
    let port = start_pingora(hyperbyte_gateway::static_plan("a", "/", vec![origin.addr()], 443));
    for i in 0..10 {
        let resp = text(&exchange(port, &get("/", ""), WAIT));
        assert!(resp.starts_with("HTTP/1.1 200"), "{i}: {resp}");
    }
}

#[test]
fn both_engines_say_504_for_a_backend_that_is_too_slow() {
    let origin = RecordingOrigin::with_handler(|_, _, _| {
        thread::sleep(Duration::from_secs(5));
        false
    });
    let make = || plan_for_ingresses(ingress("/", json!({"proxy-read-timeout": "1"}), false), origin.addr());
    for port in [start_fast(make()), start_pingora(make())] {
        let resp = text(&exchange(port, &get("/", ""), Duration::from_secs(4)));
        assert!(resp.starts_with("HTTP/1.1 504"), "{resp}");
    }
}

fn both_engines(make: impl Fn() -> Plan) -> [(&'static str, u16); 2] {
    [("http/1", start_fast(make())), ("pingora", start_pingora(make()))]
}

fn set_backend(plan: &mut Plan, set: BackendSet) {
    for handle in plan.backends.values_mut() {
        handle.set.store(Arc::new(BackendSet::new("x", set.endpoints.iter().map(|e| e.addr).collect(), set.policy, set.protocol)));
    }
}

#[test]
fn rate_limits_slow_down_password_guessing() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let annotations = json!({"auth-type": "basic", "limit-rpm": "5", "limit-burst-multiplier": "1"});
    for (engine, port) in both_engines(|| with_users(ingress("/", annotations.clone(), false), origin.addr(), "u:p")) {
        let answers: Vec<String> =
            (0..20).map(|_| text(&exchange(port, &get("/", "Authorization: Basic dTp4\r\n"), WAIT))[9..12].to_string()).collect();
        assert_eq!(answers.iter().filter(|a| *a == "401").count(), 6, "{engine}: {answers:?}");
        assert!(answers[6..].iter().all(|a| a == "429"), "{engine}: {answers:?}");
    }
}

#[test]
fn a_handed_off_request_is_limited_once() {
    let origin = TlsOrigin::start(&temp_dir("limit-origin"));
    let annotations = json!({"backend-protocol": "HTTPS", "limit-rpm": "5", "limit-burst-multiplier": "1", "limit-connections": "1"});
    let port = start_both("limit-once", || plan_for_ingresses(ingress("/", annotations.clone(), false), origin.addr));
    let answers: Vec<String> = (0..8).map(|_| text(&exchange(port, &get("/", ""), WAIT))[9..12].to_string()).collect();
    assert_eq!(answers, ["200", "200", "200", "200", "200", "200", "429", "429"]);
    // Only the handoff socket may say a request was admitted.
    let direct = start_pingora(plan_for_ingresses(ingress("/", annotations, false), origin.addr));
    let spoofed = (0..8).filter(|_| text(&exchange(direct, &get("/", "X-Hb-Admitted: 1\r\n"), WAIT)).starts_with("HTTP/1.1 200")).count();
    assert_eq!(spoofed, 6);
}

#[test]
fn hashing_by_client_or_host_is_the_same_on_both_engines() {
    use hyperbyte_gateway::plan::HashKey;
    for key in [HashKey::RemoteAddr, HashKey::Host, HashKey::RequestUri] {
        let origins: Vec<_> = (0..5).map(|_| RecordingOrigin::start(vec![OK2.to_vec()])).collect();
        let addrs: Vec<_> = origins.iter().map(|o| o.addr()).collect();
        let make = || {
            let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![addrs[0]], 443);
            set_backend(&mut plan, BackendSet::new("x", addrs.clone(), LbPolicy::Hash(key), Protocol::Http));
            plan
        };
        for (_, port) in both_engines(make) {
            for _ in 0..10 {
                exchange(port, &get("/same?q=1", ""), WAIT);
            }
        }
        let used: Vec<usize> = origins.iter().map(|o| o.received_text().matches("GET /same").count()).filter(|n| *n > 0).collect();
        assert_eq!(used, [20], "{key:?}: one endpoint for all");
    }
}

#[test]
fn affinity_settles_on_a_new_endpoint_and_leaves_the_apps_cookies() {
    let origin = RecordingOrigin::start(vec![b"HTTP/1.1 200 OK\r\nSet-Cookie: app=1\r\nContent-Length: 2\r\n\r\nok".to_vec()]);
    let make = || plan_for_ingresses(ingress("/", json!({"affinity": "cookie", "session-cookie-name": "pin"}), false), origin.addr());
    for (engine, port) in both_engines(make) {
        let gone = text(&exchange(port, &get("/", "Cookie: pin=10.255.0.1:80\r\n"), WAIT)).to_lowercase();
        assert!(gone.contains(&format!("set-cookie: pin={}", origin.addr())), "{engine}: {gone}");
        assert!(gone.contains("set-cookie: app=1"), "{engine}: {gone}");
        let pinned = text(&exchange(port, &get("/", &format!("Cookie: pin={}\r\n", origin.addr())), WAIT)).to_lowercase();
        assert!(!pinned.contains("pin=") && pinned.contains("app=1"), "{engine}: {pinned}");
    }
}

#[test]
fn cors_names_the_asking_origin_once() {
    let origin = RecordingOrigin::start(vec![
        b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nVary: Accept\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    ]);
    let annotations = json!({"enable-cors": "true", "cors-allow-origin": "https://a.com, https://b.com"});
    for (engine, port) in both_engines(|| plan_for_ingresses(ingress("/", annotations.clone(), false), origin.addr())) {
        let ask = |method: &str, from: &str| {
            let raw = format!("{method} / HTTP/1.1\r\nHost: a\r\nOrigin: {from}\r\nConnection: close\r\n\r\n");
            text(&exchange(port, raw.as_bytes(), WAIT)).to_lowercase()
        };
        let ok = ask("GET", "https://b.com");
        assert_eq!(ok.matches("access-control-allow-origin:").count(), 1, "{engine}: {ok}");
        assert!(ok.contains("access-control-allow-origin: https://b.com\r\n"), "{engine}: {ok}");
        assert!(ok.contains("vary: accept") && ok.contains("vary: origin"), "{engine}: {ok}");
        assert!(ask("OPTIONS", "https://a.com").starts_with("http/1.1 204"), "{engine}");
        let stranger = ask("OPTIONS", "https://evil.com");
        assert!(!stranger.contains("evil.com") && !stranger.starts_with("http/1.1 204"), "{engine}: {stranger}");
    }
}

#[test]
fn an_unusable_backends_share_is_500_on_both_engines() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let make = || {
        let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![origin.addr()], 443);
        let set = BackendSet::from_groups("static/upstream", vec![(3, vec![origin.addr()])], 1, LbPolicy::RoundRobin, Protocol::Http);
        plan.backends.insert("static/upstream".into(), BackendHandle::new(set));
        plan
    };
    for (engine, port) in both_engines(make) {
        let failed = (0..20).filter(|_| text(&exchange(port, &get("/", ""), WAIT)).starts_with("HTTP/1.1 500")).count();
        assert_eq!(failed, 5, "{engine}");
    }
}

/// Two backends: the first dies after reading some of the body. Returns their addresses and
/// how many body bytes the second received.
fn dying_backend_and_another() -> ([std::net::SocketAddr; 2], std::sync::Arc<std::sync::Mutex<Vec<usize>>>) {
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addrs = [first.local_addr().unwrap(), second.local_addr().unwrap()];
    let stored = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&stored);
    let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for listener in [first, second] {
        let (seen, served) = (Arc::clone(&seen), Arc::clone(&served));
        thread::spawn(move || {
            for mut sock in listener.incoming().flatten() {
                let dies = served.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
                let (mut buf, mut got) = (vec![0; 65536], Vec::new());
                while let Ok(n) = sock.read(&mut buf) {
                    got.extend_from_slice(&buf[..n]);
                    if n == 0 || dies && got.len() > 150_000 || got.ends_with(b"0\r\n\r\n") {
                        break;
                    }
                }
                if !dies {
                    seen.lock().unwrap().push(got.iter().filter(|b| **b == b'@').count());
                    let _ = sock.write_all(OK2);
                }
            }
        });
    }
    (addrs, stored)
}

/// Two backends' halves of an answer must not become one: once the client has some of it,
/// the request cannot go elsewhere.
#[test]
fn an_answer_that_has_begun_is_not_continued_by_another_backend() {
    for (kind, head, piece) in [
        ("a length", "Content-Length: 100\r\n", None),
        ("chunks", "Transfer-Encoding: chunked\r\n", Some("32\r\n")),
        ("until it closes", "Connection: close\r\n", None),
    ] {
        let backend = |letter: u8, dies: bool| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            thread::spawn(move || {
                for mut sock in listener.incoming().flatten() {
                    let _ = sock.read(&mut [0; 4096]);
                    let mut half = piece.unwrap_or("").as_bytes().to_vec();
                    half.extend_from_slice(&[letter; 50]);
                    half.extend_from_slice(if piece.is_some() { b"\r\n" } else { b"" });
                    let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\n{head}\r\n").as_bytes());
                    let _ = sock.write_all(&half);
                    thread::sleep(Duration::from_millis(200));
                    if dies {
                        socket2::SockRef::from(&sock).set_linger(Some(Duration::ZERO)).unwrap();
                        continue;
                    }
                    let _ = sock.write_all(&half);
                    let _ = sock.write_all(if piece.is_some() { b"0\r\n\r\n" } else { b"" });
                }
            });
            addr
        };
        let make = || hyperbyte_gateway::static_plan("a", "/", vec![backend(b'A', true), backend(b'B', false)], 443);
        for (engine, port) in both_engines(make) {
            let mut begun = 0;
            for _ in 0..4 {
                let resp = text(&exchange(port, &get("/", ""), WAIT));
                let body = resp.split_once("\r\n\r\n").map_or("", |(_, body)| body);
                assert!(!(body.contains("AA") && body.contains("BB")), "{engine}, {kind}: two answers in one: {body}");
                if body.contains("AA") {
                    begun += 1;
                    assert!(!body.ends_with("0\r\n\r\n"), "{engine}, {kind}: half an answer marked complete: {body}");
                }
            }
            assert!(begun > 0, "{engine}, {kind}: the failing backend was never asked");
        }
    }
}

/// A backend that answers without a length and hangs up during an upload: on Pingora too the
/// client must not take what came for the whole.
#[test]
fn an_answer_cut_short_during_an_upload_is_not_complete() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut buf = [0; 4096];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    seen.extend_from_slice(&buf[..n]);
                }
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial");
                if seen.starts_with(b"POST") {
                    thread::sleep(Duration::from_millis(200));
                    socket2::SockRef::from(&sock).set_linger(Some(Duration::ZERO)).unwrap();
                }
            });
        }
    });
    let make = || plan_for_ingresses(ingress("/", json!({"proxy-body-size": "0"}), false), addr);
    for (engine, port) in both_engines(make) {
        for round in 0..5 {
            let mut client = connect(port);
            client.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100000000\r\n\r\n").unwrap();
            let mut sender = client.try_clone().unwrap();
            let sending = thread::spawn(move || {
                for _ in 0..300 {
                    if sender.write_all(&[b'x'; 60_000]).is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            });
            let mut resp = Vec::new();
            let _ = client.read_to_end(&mut resp);
            let _ = client.shutdown(std::net::Shutdown::Both);
            sending.join().unwrap();
            let resp = text(&resp);
            assert!(resp.contains("partial") && !resp.ends_with("0\r\n\r\n"), "{engine}, round {round}: {resp:?}");
        }
        // Without a body to wait for, the end of the connection is the end of the answer.
        let resp = text(&exchange(port, &get("/", ""), WAIT));
        assert!(resp.contains("partial") && resp.ends_with("0\r\n\r\n"), "{engine}: {resp:?}");
    }
}

/// Pingora keeps 64 KB of a request body to send again. Past that a retry would send only
/// what the client had left, and the backend would store the tail as the whole.
#[test]
fn a_partly_sent_upload_is_not_retried() {
    for (size, retried) in [(400_000, false), (20_000, true)] {
        let (addrs, stored) = dying_backend_and_another();
        // The small one fails before any answer, when the backend stops reading.
        let port = start_pingora(hyperbyte_gateway::static_plan("a", "/", addrs.to_vec(), 443));
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.write_all(b"PUT /f HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").unwrap();
        for _ in 0..size / 10_000 {
            let mut chunk = b"2710\r\n".to_vec();
            chunk.resize(chunk.len() + 10_000, b'@');
            chunk.extend_from_slice(b"\r\n");
            if client.write_all(&chunk).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let _ = client.write_all(b"0\r\n\r\n");
        let resp = text(&read_until_quiet(&mut client));
        let stored = stored.lock().unwrap().clone();
        assert!(stored.iter().all(|n| *n == size), "{size} bytes sent, {stored:?} stored, answer {resp:?}");
        assert_eq!(resp.starts_with("HTTP/1.1 200"), retried, "{size}: {resp:?}");
    }
}

#[test]
fn a_body_sent_again_counts_once_against_its_limit() {
    let (addrs, stored) = dying_backend_and_another();
    let mut plan = plan_for_ingresses(ingress("/", json!({"proxy-body-size": "30k"}), false), addrs[0]);
    set_backend(&mut plan, BackendSet::new("x", addrs.to_vec(), LbPolicy::RoundRobin, Protocol::Http));
    let port = start_pingora(plan);
    let mut request = b"PUT /f HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4e20\r\n".to_vec();
    request.resize(request.len() + 20_000, b'@');
    request.extend_from_slice(b"\r\n0\r\n\r\n");
    let resp = text(&exchange(port, &request, WAIT * 2));
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(*stored.lock().unwrap(), [20_000]);
}
