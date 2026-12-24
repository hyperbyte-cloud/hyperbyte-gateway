//! What must hold however a client connects: HTTP, HTTPS and HTTP/2, through the gateway as
//! it runs by default.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hyperbyte_gateway::plan::{BackendSet, BasicAuth, Plan};
use serde_json::json;

mod support;
use support::stack::{backend, grpc_backend, h2_connect, read_body, reset, tls_connect, Ask, Stack, Via, Wire, EVERY_WAY};
use support::*;

/// Ingress paths of host `a` with their annotations (names without the prefix).
fn plan(paths: &[(&str, serde_json::Value)], origin: SocketAddr) -> Plan {
    let ingresses = paths.iter().enumerate().map(|(i, (path, annotations))| {
        let annotations: serde_json::Map<_, _> =
            annotations.as_object().unwrap().iter().map(|(k, v)| (format!("nginx.ingress.kubernetes.io/{k}"), v.clone())).collect();
        json!({"metadata": {"name": format!("i{i}"), "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [
                {"path": path, "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}})
    });
    plan_for_ingresses(serde_json::Value::Array(ingresses.collect()), origin)
}

/// The same, with several endpoints behind the Service.
fn plan_with(annotations: serde_json::Value, endpoints: &[SocketAddr]) -> Plan {
    let plan = plan(&[("/", annotations)], endpoints[0]);
    for handle in plan.backends.values() {
        let set = handle.set.load();
        handle.set.store(Arc::new(BackendSet::new("x", endpoints.to_vec(), set.policy.clone(), set.protocol)));
    }
    plan
}

/// Refuses connections, and nobody else will listen there.
fn dead_endpoint() -> SocketAddr {
    ([127, 0, 0, 1], free_port()).into()
}

fn requests(origin: &RecordingOrigin) -> usize {
    origin.received_text().matches(" HTTP/1.1\r\n").count()
}

#[test]
fn a_plain_request_and_a_large_body_arrive_whole() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let stack = Stack::start(plan(&[("/", json!({"proxy-body-size": "0"}))], origin.addr()));
    for via in EVERY_WAY {
        let answer = stack.get(via, "/x");
        assert_eq!((answer.status(), answer.text().as_str()), (200, "ok"), "{via:?}");
        for ask in [Ask::new("POST", "/y"), Ask::new("POST", "/y").undeclared()] {
            assert_eq!(stack.ask(via, ask.body(vec![b'@'; 700_000])).status(), 200, "{via:?}");
        }
    }
    assert_eq!(origin.received().iter().filter(|b| **b == b'@').count(), 6 * 700_000);
}

/// The HTTP/1 engine's request buffer once had a gap, as wide as the request head, between
/// "full" and "enough to connect": an upload that paused inside it hung.
#[test]
fn an_upload_may_pause_anywhere() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let stack = Stack::start(plan(&[("/", json!({}))], origin.addr()));
    for via in EVERY_WAY {
        for first in [1, 16_384, 65_236, 65_336, 65_436, 65_486, 65_535, 65_536, 65_537, 131_000] {
            let ask = Ask::new("POST", "/").body(vec![b'x'; first]).then(Duration::from_millis(60), vec![b'x'; 200_000 - first]);
            assert_eq!(stack.ask(via, ask).status(), 200, "{via:?}, a pause after {first} bytes");
        }
    }
}

// --- Access control ---

#[test]
fn an_allow_list_holds() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let paths = [
        ("/no", json!({"whitelist-source-range": "10.0.0.0/8"})),
        ("/yes", json!({"whitelist-source-range": "127.0.0.0/8"})),
        ("/broken", json!({"whitelist-source-range": "nonsense"})),
    ];
    let stack = Stack::start(plan(&paths, origin.addr()));
    for via in EVERY_WAY {
        let forged = |ask: Ask| {
            ask.header("X-Real-IP", "10.0.0.1")
                .header("X-Forwarded-For", "10.0.0.1")
                .header("X-Hb-Client-Addr", "10.0.0.1")
                .header("X-Hb-Admitted", "1")
        };
        let before = requests(&origin);
        for path in ["/no", "/no/x", "//no", "/yes/../no", "/%6eo"] {
            assert_eq!(stack.get(via, path).status(), 403, "{via:?} {path}");
        }
        assert_eq!(stack.ask(via, forged(Ask::new("GET", "/no"))).status(), 403, "{via:?}");
        assert_eq!(stack.get(via, "/broken").status(), 503, "{via:?}");
        assert_eq!(requests(&origin), before, "{via:?}: nothing got through");
        assert_eq!(stack.get(via, "/yes").status(), 200, "{via:?}");
    }
}

#[test]
fn a_password_holds_and_stays_here() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let users = format!("sha:{{SHA}}{}\nbcrypt:{}\n", "0DPiKuNIrrVmD8IUCuw1hQxNqZc=", bcrypt::hash("admin", 4).unwrap());
    let mut plan = plan(&[("/", json!({"auth-type": "basic"}))], origin.addr());
    let rule = &mut plan.hosts[0].paths[0];
    assert!(rule.denied, "without users nobody gets in");
    rule.denied = false;
    rule.auth = Some(Arc::new(BasicAuth::from_htpasswd(&users)));
    let stack = Stack::start(plan);
    let basic = |login: &str| format!("Basic {}", openssl::base64::encode_block(login.as_bytes()));
    for via in EVERY_WAY {
        let before = requests(&origin);
        let answer = stack.get(via, "/");
        assert_eq!(answer.status(), 401, "{via:?}");
        assert_eq!(answer.header("www-authenticate"), Some("Basic realm=\"ingress\""), "{via:?}");
        for login in ["sha:wrong", "bcrypt:wrong", "nobody:admin", "sha:", ":"] {
            let answer = stack.ask(via, Ask::new("GET", "/").header("Authorization", &basic(login)));
            assert_eq!(answer.status(), 401, "{via:?} {login}");
        }
        assert_eq!(requests(&origin), before, "{via:?}: nothing got through");
        for login in ["sha:admin", "bcrypt:admin"] {
            let answer = stack.ask(via, Ask::new("GET", "/").header("Authorization", &basic(login)));
            assert_eq!(answer.status(), 200, "{via:?} {login}");
        }
    }
    assert!(!origin.received_text().to_lowercase().contains("authorization"));
}

#[test]
fn limits_hold() {
    let origin = RecordingOrigin::with_handler(|_, req, sock| {
        if req.starts_with(b"GET /slow") {
            thread::sleep(Duration::from_millis(1500));
        }
        sock.write_all(OK2).is_ok()
    });
    for via in EVERY_WAY {
        // A gateway each: the three ways are one client to a rate limit.
        let paths = [("/", json!({"limit-rpm": "4", "limit-burst-multiplier": "1"})), ("/slow", json!({"limit-connections": "2"}))];
        let stack = Stack::start(plan(&paths, origin.addr()));
        let statuses: Vec<u16> = (0..12).map(|_| stack.get(via, "/").status()).collect();
        assert_eq!(statuses.iter().filter(|s| **s == 200).count(), 5, "{via:?}: the rate and one more: {statuses:?}");
        assert!(statuses[5..].iter().all(|s| *s == 429), "{via:?}: {statuses:?}");
        let mut together: Vec<u16> = thread::scope(|scope| {
            let running: Vec<_> = (0..5).map(|_| scope.spawn(|| stack.get(via, "/slow").status())).collect();
            running.into_iter().map(|r| r.join().unwrap()).collect()
        });
        together.sort_unstable();
        assert_eq!(together, [200, 200, 429, 429, 429], "{via:?}");
        assert_eq!(stack.get(via, "/slow").status(), 200, "{via:?}: the places are free again");
    }
}

#[test]
fn a_body_over_its_limit_is_refused() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let stack = Stack::start(plan(&[("/", json!({"proxy-body-size": "100k"}))], origin.addr()));
    for via in EVERY_WAY {
        for declared in [true, false] {
            let ask = |size: usize| {
                let ask = Ask::new("POST", "/").body(vec![b'x'; size / 2]).body(vec![b'x'; size - size / 2]);
                stack.ask(via, if declared { ask } else { ask.undeclared() })
            };
            assert_eq!(ask(102_400).status(), 200, "{via:?}, declared {declared}");
            assert_eq!(ask(102_401).status(), 413, "{via:?}, declared {declared}");
            assert_eq!(ask(3_000_000).status(), 413, "{via:?}, declared {declared}");
        }
    }
}

/// The backend is told who the client is and how it came, whatever the client says.
#[test]
fn a_client_cannot_speak_for_the_gateway() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let stack = Stack::start(plan(&[("/", json!({}))], origin.addr()));
    for via in EVERY_WAY {
        let before = origin.received().len();
        let mut ask = Ask::new("GET", "/");
        for (name, value) in [
            ("X-Real-IP", "6.6.6.6"),
            ("X-Forwarded-For", "6.6.6.6"),
            ("X-Forwarded-Host", "evil"),
            ("X-Forwarded-Proto", "evil"),
            ("X-Forwarded-Port", "666"),
            ("X-Scheme", "evil"),
            ("X-Forwarded-Scheme", "evil"),
            ("X-Original-Forwarded-For", "7.7.7.7"),
            ("X-Original-Forwarded-Host", "worse"),
            ("X-Hb-Client-Addr", "6.6.6.6"),
            ("X-Hb-Forwarded-Proto", "evil"),
            ("X-Hb-Admitted", "evil"),
            ("X-Hb-Canary", "evil"),
        ] {
            ask = ask.header(name, value);
        }
        assert_eq!(stack.ask(via, ask).status(), 200, "{via:?}");
        let seen = text(&origin.received()[before..]).to_lowercase();
        let (scheme, port) = if via == Via::Http { ("http", "80") } else { ("https", "443") };
        for line in [
            "host: a",
            "x-real-ip: 127.0.0.1",
            "x-forwarded-for: 127.0.0.1",
            "x-forwarded-host: a",
            &format!("x-forwarded-proto: {scheme}"),
            &format!("x-forwarded-port: {port}"),
            &format!("x-scheme: {scheme}"),
            &format!("x-forwarded-scheme: {scheme}"),
        ] {
            assert_eq!(seen.matches(&format!("\r\n{line}\r\n")).count(), 1, "{via:?} {line}: {seen}");
        }
        // What the client claimed is passed on under the names that say so, as nginx does, and
        // nowhere else. It cannot use those names itself.
        let mut seen = seen;
        for line in ["x-original-forwarded-for: 6.6.6.6", "x-original-forwarded-host: evil"] {
            assert_eq!(seen.matches(&format!("\r\n{line}\r\n")).count(), 1, "{via:?} {line}: {seen}");
            seen = seen.replace(line, "");
        }
        for claim in ["6.6.6.6", "7.7.7.7", "evil", "worse", "666"] {
            assert!(!seen.contains(claim), "{via:?} {claim}: {seen}");
        }
    }
}

/// A route's own header rules have the last word, whichever engine applies them.
#[test]
fn a_routes_header_rules_replace_the_gateways() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let mut plan = plan(&[("/", json!({}))], origin.addr());
    let rules = &mut plan.hosts[0].paths[0].request_headers;
    rules.set.push(("X-Scheme".into(), "mine".into()));
    rules.remove.push("X-Forwarded-Port".into());
    let stack = Stack::start(plan);
    for via in EVERY_WAY {
        let before = origin.received().len();
        assert_eq!(stack.get(via, "/").status(), 200, "{via:?}");
        let seen = text(&origin.received()[before..]).to_lowercase();
        assert_eq!(seen.matches("\r\nx-scheme:").count(), 1, "{via:?}: {seen}");
        assert!(seen.contains("\r\nx-scheme: mine\r\n") && !seen.contains("x-forwarded-port"), "{via:?}: {seen}");
        assert!(seen.contains("\r\nx-real-ip: 127.0.0.1\r\n"), "{via:?}: {seen}");
    }
}

/// A request that is refused without reading its body must not leave that body to be read as
/// the next request.
#[test]
fn a_refused_body_is_not_the_next_request() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let paths = [("/no", json!({"whitelist-source-range": "10.0.0.0/8"})), ("/", json!({}))];
    let stack = Stack::start(plan(&paths, origin.addr()));
    let hidden = "GET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n";
    let outer = format!("POST /no HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{hidden}", hidden.len());
    let talk = |sock: &mut dyn Wire| {
        sock.write_all(outer.as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(100));
        let _ = sock.write_all(b"GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        let mut got = Vec::new();
        let _ = sock.read_to_end(&mut got);
        text(&got)
    };
    for answers in [talk(&mut connect(stack.http)), talk(&mut tls_connect(stack.https, "a", b"\x08http/1.1"))] {
        assert!(answers.starts_with("HTTP/1.1 403"), "{answers}");
    }
    assert!(!origin.received_text().contains("smuggled"), "{}", origin.received_text());
}

// --- Retries ---

/// Whatever a backend dies of and whenever, no other may be given part of a body, and a
/// client told 200 has had all of it stored.
#[test]
fn a_body_is_stored_whole_or_not_at_all() {
    for via in EVERY_WAY {
        for (method, annotations) in [
            ("PUT", json!({"proxy-body-size": "0"})),
            ("POST", json!({"proxy-body-size": "0", "proxy-next-upstream": "error timeout non_idempotent"})),
        ] {
            for (size, dies_after) in [
                (20_000, 0),
                (20_000, 15_000),
                (70_000, 1),
                (70_000, 66_000),
                (100_000, 50_000),
                (140_000, 70_000),
                (70_000, 70_000),
                (100_000, 100_000),
                (400_000, 400_000),
                (400_000, 1),
                (400_000, 200_000),
            ] {
                let stored = Arc::new(Mutex::new(Vec::new()));
                let first = Arc::new(Mutex::new(true));
                let make = || {
                    let (stored, first) = (Arc::clone(&stored), Arc::clone(&first));
                    backend(false, move |sock, head, mut got| {
                        if std::mem::replace(&mut *first.lock().unwrap(), false) {
                            let mut buf = [0; 4096];
                            // The body arrives in chunks: all of it ends with the last one.
                            while got.len() < dies_after || dies_after == size && !got.ends_with(b"0\r\n\r\n") {
                                match sock.read(&mut buf) {
                                    Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                                    _ => return,
                                }
                            }
                            return;
                        }
                        let body = read_body(sock, &head, got);
                        stored.lock().unwrap().push(body.map(|b| b.len()));
                        let _ = sock.write_all(OK2);
                    })
                };
                let stack = Stack::start(plan_with(annotations.clone(), &[make(), make()]));
                // In pieces, so that the backend dies while more is to come.
                let mut ask = Ask::new(method, "/f").undeclared();
                for _ in 0..10 {
                    ask = ask.then(Duration::from_millis(3), vec![b'x'; size / 10]);
                }
                let answer = stack.ask(via, ask);
                thread::sleep(Duration::from_millis(30));
                let stored = stored.lock().unwrap().clone();
                let case =
                    format!("{via:?} {method} {size}, dies after {dies_after}: {} {:?}, stored {stored:?}", answer.status, answer.broken);
                assert!(!answer.gave_up(), "left waiting: {case}");
                assert!(stored.iter().all(|n| *n == Some(size)), "sent somewhere in part: {case}");
                if answer.broken.is_none() && answer.status == 200 {
                    assert_eq!(stored, [Some(size)], "{case}");
                }
                if size == 20_000 {
                    assert_eq!(answer.status(), 200, "small enough to send again: {case}");
                }
            }
        }
    }
}

/// Two backends' halves must not become one answer.
#[test]
fn an_answer_that_has_begun_stays_with_its_backend() {
    for via in EVERY_WAY {
        for status in ["200 OK", "206 Partial Content", "404 Not Found"] {
            for (framing, chunked) in
                [("Content-Length: 100\r\n", false), ("Transfer-Encoding: chunked\r\n", true), ("Connection: close\r\n", false)]
            {
                let half = |letter: u8, dies: bool| {
                    backend(false, move |sock, _, _| {
                        let piece = |n: usize| if chunked { [&b"32\r\n"[..], &vec![letter; n], b"\r\n"].concat() } else { vec![letter; n] };
                        let _ = sock.write_all(format!("HTTP/1.1 {status}\r\n{framing}\r\n").as_bytes());
                        let _ = sock.write_all(&piece(50));
                        thread::sleep(Duration::from_millis(60));
                        if dies {
                            return reset(sock);
                        }
                        let _ = sock.write_all(&piece(50));
                        let _ = sock.write_all(if chunked { b"0\r\n\r\n" } else { b"" });
                    })
                };
                let stack = Stack::start(plan_with(json!({}), &[half(b'A', true), half(b'B', false)]));
                let mut cut = 0;
                for _ in 0..4 {
                    let answer = stack.get(via, "/");
                    let body = answer.text();
                    let case = format!("{via:?} {status} {framing:?}: {} {:?} {body}", answer.status, answer.broken);
                    match (body.contains('A'), body.contains('B')) {
                        (true, false) => {
                            assert!(answer.broken.is_some() && !answer.gave_up(), "half an answer taken for a whole one: {case}");
                            cut += 1;
                        }
                        (false, true) => assert_eq!((answer.broken.as_deref(), body.len()), (None, 100), "{case}"),
                        _ => panic!("{case}"),
                    }
                }
                assert!(cut > 0, "{via:?} {status} {framing:?}: the dying backend was never asked");
            }
        }
    }
}

/// Nothing was sent to an endpoint that refused the connection, so any request may go to
/// another one.
#[test]
fn a_refused_connection_goes_to_another_endpoint() {
    for via in EVERY_WAY {
        for (method, size) in [("GET", 0), ("POST", 10), ("PATCH", 10), ("POST", 300_000)] {
            let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
            let stack = Stack::start(plan_with(json!({}), &[dead_endpoint(), dead_endpoint(), origin.addr()]));
            for i in 0..6 {
                let ask = Ask::new(method, "/");
                let answer = stack.ask(via, if size > 0 { ask.body(vec![b'@'; size]) } else { ask });
                assert_eq!(answer.status(), 200, "{via:?} {method} of {size}, request {i}");
            }
            assert_eq!(origin.received().iter().filter(|b| **b == b'@').count(), 6 * size, "{via:?} {method}: once each");
        }
    }
}

/// The backend had the request and may have acted on it.
#[test]
fn a_post_is_never_sent_twice() {
    for via in EVERY_WAY {
        let seen = Arc::new(Mutex::new(0));
        let make = || {
            let seen = Arc::clone(&seen);
            backend(false, move |sock, head, got| {
                read_body(sock, &head, got);
                *seen.lock().unwrap() += 1;
            })
        };
        let stack = Stack::start(plan_with(json!({}), &[make(), make(), make()]));
        assert_eq!(stack.ask(via, Ask::new("POST", "/").body("pay")).status(), 502, "{via:?}");
        assert_eq!(*seen.lock().unwrap(), 1, "{via:?}");
        assert_eq!(stack.get(via, "/").status(), 502, "{via:?}");
        assert!(*seen.lock().unwrap() > 2, "{via:?}: a GET is tried elsewhere");
    }
}

#[test]
fn proxy_next_upstream_says_what_is_tried_again() {
    let slow = || backend(false, |_, _, _| thread::sleep(Duration::from_secs(4)));
    for via in EVERY_WAY {
        for (annotations, dead, status) in [
            (json!({"proxy-next-upstream": "error"}), true, 200),
            (json!({"proxy-next-upstream": "timeout"}), true, 502),
            (json!({"proxy-next-upstream": "off"}), true, 502),
            (json!({"proxy-next-upstream-tries": "1"}), true, 502),
            (json!({"proxy-next-upstream-tries": "2"}), true, 200),
            (json!({"proxy-next-upstream": "timeout", "proxy-read-timeout": "1"}), false, 200),
            (json!({"proxy-next-upstream": "error", "proxy-read-timeout": "1"}), false, 504),
        ] {
            let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
            let bad = if dead { dead_endpoint() } else { slow() };
            // Whichever comes first, one of two requests starts at the bad one.
            let stack = Stack::start(plan_with(annotations.clone(), &[bad, origin.addr()]));
            let mut statuses = [stack.get(via, "/").status(), stack.get(via, "/").status()];
            statuses.sort_unstable();
            assert_eq!(statuses, [200, status], "{via:?} {annotations}");
        }
    }
}

/// An endpoint that failed is left alone for a while.
#[test]
fn a_failed_endpoint_is_avoided() {
    for via in EVERY_WAY {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan_with(json!({"proxy-next-upstream": "off"}), &[dead_endpoint(), origin.addr()]));
        let statuses: Vec<u16> = (0..10).map(|_| stack.get(via, "/").status()).collect();
        assert_eq!(statuses.iter().filter(|s| **s == 502).count(), 1, "{via:?}: {statuses:?}");
    }
}

#[test]
fn an_endpoint_that_does_not_answer_a_connection_is_given_up() {
    // With its queue full, the kernel drops what else comes.
    let full = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    full.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
    full.listen(0).unwrap();
    let addr = full.local_addr().unwrap().as_socket().unwrap();
    let _waiting: Vec<_> = (0..4).map(|_| std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200))).collect();
    for via in EVERY_WAY {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        for (next, status) in [("off", 504), ("timeout", 200)] {
            let annotations = json!({"proxy-connect-timeout": "1", "proxy-next-upstream": next});
            let stack = Stack::start(plan_with(annotations, &[addr, origin.addr()]));
            let started = std::time::Instant::now();
            let mut statuses = [stack.get(via, "/").status(), stack.get(via, "/").status()];
            statuses.sort_unstable();
            assert_eq!(statuses, [200, status], "{via:?} {next}");
            let took = started.elapsed();
            assert!(took > Duration::from_millis(900) && took < Duration::from_secs(4), "{via:?} {next}: {took:?}");
        }
    }
}

// --- Slow and broken ---

#[test]
fn read_timeout_is_for_the_backend_not_the_client() {
    for via in EVERY_WAY {
        let quick = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan(&[("/", json!({"proxy-read-timeout": "1"}))], quick.addr()));
        for declared in [true, false] {
            let ask = Ask::new("POST", "/").body(vec![b'x'; 100_000]).then(Duration::from_millis(2500), vec![b'x'; 1000]);
            let answer = stack.ask(via, if declared { ask } else { ask.undeclared() });
            assert_eq!(answer.status(), 200, "{via:?}, declared {declared}: the client took its time");
        }
        let silent = backend(false, |sock, head, got| {
            read_body(sock, &head, got);
            thread::sleep(Duration::from_secs(6));
        });
        let stack = Stack::start(plan(&[("/", json!({"proxy-read-timeout": "1"}))], silent));
        for ask in [Ask::new("GET", "/"), Ask::new("POST", "/").body(vec![b'x'; 1000])] {
            let started = std::time::Instant::now();
            assert_eq!(stack.ask(via, ask).status(), 504, "{via:?}");
            assert!(started.elapsed() < Duration::from_secs(4), "{via:?}: {:?}", started.elapsed());
        }
    }
}

#[test]
fn an_answer_cut_off_is_not_a_whole_one() {
    for via in EVERY_WAY {
        for (upload, resets) in [(false, true), (true, true)] {
            for framing in ["Content-Length: 100\r\n", "Transfer-Encoding: chunked\r\n", "Connection: close\r\n"] {
                let addr = backend(false, move |sock, _, _| {
                    let piece = if framing.starts_with("Tr") { "7\r\npartial\r\n" } else { "partial" };
                    let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\n{framing}\r\n{piece}").as_bytes());
                    thread::sleep(Duration::from_millis(150));
                    if resets {
                        reset(sock);
                    }
                });
                let stack = Stack::start(plan(&[("/", json!({"proxy-body-size": "0"}))], addr));
                let mut ask = Ask::new(if upload { "POST" } else { "GET" }, "/").undeclared();
                if upload {
                    for _ in 0..200 {
                        ask = ask.then(Duration::from_millis(2), vec![b'x'; 60_000]);
                    }
                }
                let answer = stack.ask(via, ask);
                assert!(answer.broken.is_some() && !answer.gave_up(), "{via:?} {framing:?}, upload {upload}: {answer:?}");
            }
        }
    }
}

/// A backend that falls silent in the middle of its answer: no other may go on with it.
#[test]
fn an_answer_that_stalls_is_ended() {
    for via in EVERY_WAY {
        let half = |letter: u8| {
            backend(false, move |sock, _, _| {
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
                let _ = sock.write_all(&[letter; 50]);
                thread::sleep(Duration::from_secs(5));
            })
        };
        let stack = Stack::start(plan_with(json!({"proxy-read-timeout": "1"}), &[half(b'A'), half(b'B')]));
        let started = std::time::Instant::now();
        let answer = stack.get(via, "/");
        assert!(answer.broken.is_some() && answer.body.len() == 50, "{via:?}: {answer:?}");
        assert!(started.elapsed() < Duration::from_secs(4), "{via:?}: {:?}", started.elapsed());
    }
}

/// The backend is not kept busy for a client that has left.
#[test]
fn a_backend_hears_of_a_client_that_left() {
    let (told, heard) = std::sync::mpsc::channel();
    let told = Mutex::new(told);
    let addr = backend(false, move |sock, _, _| {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n");
        while sock.write_all(&[b'x'; 1000]).is_ok() {
            thread::sleep(Duration::from_millis(5));
        }
        told.lock().unwrap().send(()).unwrap();
    });
    let stack = Stack::start(plan(&[("/", json!({}))], addr));
    let ask = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    for via in EVERY_WAY {
        match via {
            Via::Http => {
                let mut sock = connect(stack.http);
                sock.write_all(ask).unwrap();
                sock.read_exact(&mut [0; 100]).unwrap();
            }
            Via::Https => {
                let mut sock = tls_connect(stack.https, "a", b"\x08http/1.1");
                sock.write_all(ask).unwrap();
                sock.read_exact(&mut [0; 100]).unwrap();
            }
            Via::H2 => tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let mut client = h2_connect(stack.https, "a").await;
                let (answer, _) = client.send_request(http::Request::get("https://a/").body(()).unwrap(), true).unwrap();
                answer.await.unwrap().into_body().data().await.unwrap().unwrap();
            }),
        }
        heard.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| panic!("{via:?}: still sending"));
    }
}

/// A connection is used again only when both sides are done with it and neither said close.
#[test]
fn only_clean_backend_connections_are_used_again() {
    for via in EVERY_WAY {
        for (answer, reused) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true),
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", false),
            ("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", false),
        ] {
            let origin = RecordingOrigin::start(vec![answer.as_bytes().to_vec()]);
            let stack = Stack::start(plan(&[("/", json!({}))], origin.addr()));
            for _ in 0..4 {
                assert_eq!(stack.get(via, "/").status(), 200, "{via:?}");
                thread::sleep(Duration::from_millis(30));
            }
            // The last two are on workers that have had a connection already, if there are two.
            let connections = origin.connections();
            assert_eq!(connections < 4, reused, "{via:?} {answer:?}: {connections} connections for 4 requests");
        }
    }
}

/// A backend that has had all of the request and answers without a length is done when it
/// closes. The end of an HTTP/2 request may come in a frame of its own, after that.
#[test]
fn an_answer_without_a_length_is_whole_once_the_request_was() {
    for tls in [false, true] {
        let addr = backend(tls, |sock, head, got| {
            let body = read_body(sock, &head, got).unwrap();
            let _ = sock.write_all(format!("HTTP/1.0 200 OK\r\n\r\ngot {}", body.len()).as_bytes());
        });
        let annotations = if tls { json!({"backend-protocol": "HTTPS"}) } else { json!({}) };
        let stack = Stack::start(plan(&[("/", annotations)], addr));
        for via in EVERY_WAY {
            for pause in [0, 1, 50] {
                for _ in 0..10 {
                    let ask = Ask::new("POST", "/").body("hello").then(Duration::from_millis(pause), "");
                    let answer = stack.ask(via, ask);
                    let case = format!("{via:?}, TLS backend {tls}, end after {pause} ms");
                    assert_eq!((answer.status(), answer.text().as_str()), (200, "got 5"), "{case}");
                }
            }
        }
    }
}

// --- Protocols ---

#[test]
fn a_canary_gets_its_share() {
    let (main, canary) = (
        RecordingOrigin::start(vec![OK2.to_vec()]),
        RecordingOrigin::start(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ncanary".to_vec()]),
    );
    for (annotations, header, share) in [
        (json!({"canary": "true", "canary-weight": "0"}), None, 0..=0),
        (json!({"canary": "true", "canary-weight": "100"}), None, 60..=60),
        // 60 draws at 30%: outside this once in a million runs.
        (json!({"canary": "true", "canary-weight": "30"}), None, 3..=38),
        (json!({"canary": "true", "canary-by-header": "x-try"}), Some("always"), 60..=60),
        (json!({"canary": "true", "canary-by-header": "x-try", "canary-weight": "100"}), Some("never"), 0..=0),
    ] {
        let mut plan = plan(&[("/", json!({})), ("/", annotations.clone())], main.addr());
        // Both Ingresses name one Service; give the canary's its own endpoint.
        let id = plan.hosts[0].paths[0].canary.as_mut().expect("a canary").backend.clone() + "/canary";
        plan.hosts[0].paths[0].canary.as_mut().unwrap().backend.clone_from(&id);
        let set = BackendSet::new(
            id.clone(),
            vec![canary.addr()],
            hyperbyte_gateway::plan::LbPolicy::RoundRobin,
            hyperbyte_gateway::plan::Protocol::Http,
        );
        plan.backends.insert(id, hyperbyte_gateway::plan::BackendHandle::new(set));
        let stack = Stack::start(plan);
        for via in EVERY_WAY {
            let got = (0..60)
                .filter(|_| {
                    let ask = Ask::new("GET", "/");
                    stack.ask(via, if let Some(value) = header { ask.header("x-try", value) } else { ask }).text() == "canary"
                })
                .count();
            assert!(share.contains(&got), "{via:?} {annotations}: {got} of 60");
        }
    }
}

/// A canary on HTTPS is served by Pingora, the main backend by the HTTP/1 engine: one of
/// them draws, not both.
#[test]
fn a_canary_is_drawn_once() {
    let main = RecordingOrigin::start(vec![OK2.to_vec()]);
    let canary = backend(true, |sock, _, _| {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ncanary");
    });
    let mut plan = plan(&[("/", json!({})), ("/", json!({"canary": "true", "canary-weight": "50"}))], main.addr());
    let id = "shop/canary/443/https".to_string();
    plan.hosts[0].paths[0].canary.as_mut().unwrap().backend.clone_from(&id);
    let set =
        BackendSet::new(id.clone(), vec![canary], hyperbyte_gateway::plan::LbPolicy::RoundRobin, hyperbyte_gateway::plan::Protocol::Https);
    plan.backends.insert(id, hyperbyte_gateway::plan::BackendHandle::new(set));
    let stack = Stack::start(plan);
    for via in EVERY_WAY {
        let hits = (0..100).filter(|_| stack.get(via, "/").text() == "canary").count();
        assert!((40..=60).contains(&hits), "{via:?}: {hits} of 100");
    }
}

/// HTTP/1.0 knows no chunks: the end of the connection ends the answer.
#[test]
fn http10_clients_are_understood() {
    let origin = RecordingOrigin::start(vec![
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec(),
        OK2.to_vec(),
    ]);
    let stack = Stack::start(plan(&[("/", json!({}))], origin.addr()));
    let resp = text(&exchange(stack.http, b"GET / HTTP/1.0\r\nHost: a\r\n\r\n", Duration::from_secs(3)));
    assert!(resp.ends_with("\r\n\r\nhello") && !resp.to_lowercase().contains("chunked"), "{resp}");
    // Closed unless asked otherwise.
    let mut sock = connect(stack.http);
    sock.write_all(b"GET / HTTP/1.0\r\nHost: a\r\n\r\n").unwrap();
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).expect("closed");
    let mut sock = connect(stack.http);
    for _ in 0..2 {
        sock.write_all(b"GET / HTTP/1.0\r\nHost: a\r\nConnection: keep-alive\r\n\r\n").unwrap();
        assert!(read_response(&mut sock, &mut Vec::new()).0.starts_with("HTTP/1.1 200"));
    }
}

/// A 101 that nobody asked for would turn the connection into a tunnel for the next request.
#[test]
fn an_upgrade_nobody_asked_for_is_refused() {
    let addr = backend(false, |sock, _, _| {
        let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\nsurprise");
        thread::sleep(Duration::from_millis(500));
    });
    let stack = Stack::start(plan(&[("/", json!({}))], addr));
    for via in EVERY_WAY {
        let answer = stack.get(via, "/");
        assert!(answer.status() >= 400 && !answer.text().contains("surprise"), "{via:?}: {answer:?}");
    }
}

#[test]
fn websockets_work_to_both_kinds_of_backend() {
    for tls_backend in [false, true] {
        let addr = backend(tls_backend, |sock, head, got| {
            assert!(head.to_lowercase().contains("upgrade: websocket"), "{head}");
            sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
            let _ = sock.write_all(&got);
            let mut buf = [0; 65536];
            while let Ok(n) = sock.read(&mut buf) {
                if n == 0 || sock.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
        let annotations = if tls_backend { json!({"backend-protocol": "HTTPS"}) } else { json!({}) };
        let stack = Stack::start(plan(&[("/", annotations)], addr));
        for via in [Via::Http, Via::Https] {
            for round in 0..25 {
                let mut sock: Box<dyn Wire> = match via {
                    Via::Http => Box::new(connect(stack.http)),
                    _ => Box::new(tls_connect(stack.https, "a", b"\x08http/1.1")),
                };
                let case = format!("{via:?}, TLS backend {tls_backend}, round {round}");
                sock.write_all(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    sock.read_exact(&mut byte).unwrap_or_else(|err| panic!("{case}: {err} after {:?}", text(&head)));
                    head.push(byte[0]);
                }
                assert!(head.starts_with(b"HTTP/1.1 101"), "{case}: {}", text(&head));
                for size in [5, 1, 40_000] {
                    let message = vec![b'm'; size];
                    sock.write_all(&message).unwrap_or_else(|err| panic!("{case}: {err}"));
                    let mut echo = vec![0; size];
                    sock.read_exact(&mut echo).unwrap_or_else(|err| panic!("{case}: {size} bytes: {err}"));
                    assert_eq!(echo, message, "{case}");
                }
            }
        }
    }
}

#[test]
fn grpc_works_with_and_without_tls_to_the_backend() {
    for (protocol, tls) in [("GRPC", false), ("GRPCS", true)] {
        let annotations = json!({"backend-protocol": protocol, "proxy-body-size": "0"});
        let stack = Stack::start(plan(&[("/", annotations)], grpc_backend(tls)));
        let ask = |path: &str| Ask::new("POST", path).header("content-type", "application/grpc").header("te", "trailers").undeclared();

        let answer = stack.ask(Via::H2, ask("/echo").body("one").then(Duration::from_millis(50), "two"));
        assert_eq!((answer.status(), answer.text().as_str()), (200, "onetwo"), "{protocol}");
        assert_eq!(answer.header("seen-te"), Some("trailers"), "{protocol}: servers insist on it");
        let trailers: Vec<(&str, &str)> = answer.trailers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(trailers, [("grpc-status", "0"), ("grpc-message", "fine")], "{protocol}");

        let answer = stack.ask(Via::H2, ask("/echo").body(vec![b'g'; 1_000_000]));
        assert_eq!((answer.status(), answer.body.len()), (200, 1_000_000), "{protocol}");

        let answer = stack.ask(Via::H2, ask("/refuse").body("x"));
        assert_eq!((answer.status(), answer.header("grpc-status")), (200, Some("7")), "{protocol}: trailers alone");

        let answer = stack.ask(Via::H2, ask("/reset").body("x"));
        assert!(answer.broken.is_some() && !answer.gave_up(), "{protocol}: broken off, not finished: {answer:?}");

        // Each side waits for the other's message: nothing may be held back.
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let mut client = h2_connect(stack.https, "a").await;
            let request = http::Request::post("https://a/echo").header("content-type", "application/grpc").body(()).unwrap();
            let (answer, mut send) = client.send_request(request, false).unwrap();
            send.send_data("ping0".into(), false).unwrap();
            let mut stream = answer.await.unwrap().into_body();
            for i in 1..20 {
                let got = tokio::time::timeout(Duration::from_secs(5), stream.data()).await.expect("held back").unwrap().unwrap();
                assert_eq!(got, format!("ping{}", i - 1), "{protocol}");
                send.send_data(format!("ping{i}").into(), i == 19).unwrap();
            }
        });
    }
}

// --- Certificates ---

/// The names on the certificate a client is shown, and how many certificates come with it.
fn shown(stack: &Stack, via: Via, name: Option<&str>) -> (Vec<String>, usize) {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_alpn_protos(if via == Via::H2 { b"\x02h2" } else { b"\x08http/1.1" }).unwrap();
    let config = connector.build().configure().unwrap().verify_hostname(false).use_server_name_indication(name.is_some());
    let tls = config.connect(name.unwrap_or("none"), connect(stack.https)).unwrap();
    let agreed = tls.ssl().selected_alpn_protocol().map(text);
    assert_eq!(agreed.as_deref(), Some(if via == Via::H2 { "h2" } else { "http/1.1" }));
    let names = tls.ssl().peer_certificate().unwrap().subject_alt_names().unwrap();
    (names.iter().filter_map(|n| n.dnsname().map(str::to_string)).collect(), tls.ssl().peer_cert_chain().unwrap().len())
}

#[test]
fn each_name_gets_its_certificate_with_its_chain() {
    use hyperbyte_gateway::controller::ca::Ca;
    let ca = Ca::generate().unwrap();
    let certified = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let (mut chain, key) = ca.issue_server(&names).unwrap();
        chain.extend(ca.cert_pem().unwrap());
        assert_eq!(text(&chain).matches("BEGIN CERTIFICATE").count(), 2, "the certificate and its issuer");
        Arc::new(hyperbyte_gateway::plan::CertifiedKey::from_pem(&chain, &key).unwrap())
    };
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let mut plan = plan(&[("/", json!({}))], origin.addr());
    plan.certs.insert("a".into(), certified(&["a", "first"]));
    plan.certs.insert("b.example".into(), certified(&["b.example", "second"]));
    plan.default_cert = Some(certified(&["default"]));
    let stack = Stack::start(plan);
    for via in [Via::Https, Via::H2] {
        for (asked, names) in [
            (Some("a"), &["a", "first"][..]),
            (Some("B.example"), &["b.example", "second"]),
            (Some("nobody.example"), &["default"]),
            (None, &["default"]),
        ] {
            let (shown, chain) = shown(&stack, via, asked);
            assert_eq!(shown, names, "{via:?} {asked:?}");
            assert_eq!(chain, 2, "{via:?} {asked:?}: clients need the issuer to trust it");
        }
    }
}

/// Answers every request with `answer`, after reading all of it.
fn answers(answer: &'static [u8]) -> SocketAddr {
    backend(false, move |sock, head, got| {
        if read_body(sock, &head, got).is_some() {
            let _ = sock.write_all(answer);
        }
    })
}

/// `proxy-next-upstream` with statuses: another endpoint is asked, and when there is none
/// left the client gets the backend's own answer, not one of ours.
#[test]
fn a_status_can_be_reason_to_ask_another_endpoint() {
    const BUSY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy";
    const NONSENSE: &[u8] = b"nonsense\r\n\r\n";
    for via in EVERY_WAY {
        for (method, annotations, bad, status) in [
            ("GET", json!({"proxy-next-upstream": "error http_503"}), BUSY, 200),
            ("GET", json!({"proxy-next-upstream": "http_502 http_503"}), BUSY, 200),
            ("GET", json!({"proxy-next-upstream": "error http_502"}), BUSY, 503),
            ("GET", json!({}), BUSY, 503),
            ("GET", json!({"proxy-next-upstream": "http_503", "proxy-next-upstream-tries": "1"}), BUSY, 503),
            // It has the request: only what may be repeated is.
            ("POST", json!({"proxy-next-upstream": "http_503"}), BUSY, 503),
            ("POST", json!({"proxy-next-upstream": "http_503 non_idempotent"}), BUSY, 200),
            ("PUT", json!({"proxy-next-upstream": "http_503"}), BUSY, 200),
            ("GET", json!({"proxy-next-upstream": "error timeout"}), NONSENSE, 502),
            ("GET", json!({"proxy-next-upstream": "invalid_header"}), NONSENSE, 200),
        ] {
            let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
            let stack = Stack::start(plan_with(annotations.clone(), &[answers(bad), origin.addr()]));
            let ask = || {
                let ask = Ask::new(method, "/");
                stack.ask(via, if method == "GET" { ask } else { ask.body(vec![b'@'; 30_000]) })
            };
            let mut got = [ask(), ask()];
            got.sort_unstable_by_key(|answer| answer.status());
            assert_eq!([got[0].status(), got[1].status()], [200, status], "{via:?} {method} {annotations}");
            if status == 503 {
                assert_eq!(got[1].text(), "busy", "{via:?} {method} {annotations}");
            } else if status == 200 && method != "GET" {
                assert_eq!(origin.received().iter().filter(|b| **b == b'@').count(), 60_000, "{via:?} {method}");
            }
        }
        let stack = Stack::start(plan_with(json!({"proxy-next-upstream": "error http_503"}), &[answers(BUSY), answers(BUSY)]));
        let answer = stack.get(via, "/");
        assert_eq!((answer.status(), answer.text().as_str()), (503, "busy"), "{via:?}: nobody left to ask");
    }
}

/// `upstream-hash-by` takes any mix of text and variables. The same value goes to the same
/// endpoint however the client connects, and what is not in it makes no difference.
#[test]
fn requests_are_spread_by_whatever_they_are_hashed_by() {
    let endpoints: Vec<SocketAddr> = (0..5)
        .map(|i| {
            backend(false, move |sock, _, _| {
                let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{i}").as_bytes());
            })
        })
        .collect();
    // Requests by number: what the value is made of comes from `key`, the rest from `other`.
    type Make = fn(usize, usize) -> Ask;
    let cases: [(&str, Make); 9] = [
        ("$request_uri", |key, other| Ask::new("GET", &format!("/p?q={key}")).header("X-Other", &other.to_string())),
        ("$uri", |key, other| Ask::new("GET", &format!("/p{key}?q={other}"))),
        ("$args", |key, other| Ask::new("GET", &format!("/p{other}?q={key}"))),
        ("$arg_user", |key, other| Ask::new("GET", &format!("/p?x={other}&user={key}"))),
        ("$cookie_user", |key, other| Ask::new("GET", "/").header("Cookie", &format!("x={other}; user={key}"))),
        ("$http_x_user", |key, other| Ask::new("GET", &format!("/{other}")).header("X-User", &key.to_string())),
        ("${uri}-$http_x_user", |key, other| Ask::new("GET", &format!("/p?{other}")).header("X-User", &key.to_string())),
        ("$request_method$uri", |key, _| Ask::new("GET", &format!("/{key}"))),
        ("tenant-$host-$cookie_user", |key, other| Ask::new("GET", &format!("/{other}")).header("Cookie", &format!("user={key}"))),
    ];
    for (expr, make) in cases {
        let stack = Stack::start(plan_with(json!({"upstream-hash-by": expr}), &endpoints));
        let mut used = std::collections::BTreeSet::new();
        for key in 0..12 {
            let went: std::collections::BTreeSet<String> =
                EVERY_WAY.iter().flat_map(|via| (0..3).map(|other| stack.ask(*via, make(key, other)).text())).collect();
            assert_eq!(went.len(), 1, "{expr}, value {key}: one endpoint for all");
            used.extend(went);
        }
        assert!(used.len() > 1, "{expr}: spread over endpoints");
    }
    for expr in ["$remote_addr", "$binary_remote_addr", "$scheme"] {
        let stack = Stack::start(plan_with(json!({"upstream-hash-by": expr}), &endpoints));
        let went: std::collections::BTreeSet<String> = (0..10).map(|i| stack.get(Via::H2, &format!("/{i}")).text()).collect();
        assert_eq!(went.len(), 1, "{expr}: one client, one endpoint");
    }
}

/// `proxy-buffer-size` is what the head of an answer has to fit in; 4 KiB unless set.
#[test]
fn an_answer_whose_head_is_too_large_is_refused() {
    for via in EVERY_WAY {
        for (annotations, size, status) in [
            (json!({}), 3_000, 200),
            (json!({}), 6_000, 502),
            (json!({"proxy-buffer-size": "16k"}), 6_000, 200),
            (json!({"proxy-buffer-size": "16k"}), 20_000, 502),
        ] {
            let addr = backend(false, move |sock, _, _| {
                let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 2\r\n\r\nok", "x".repeat(size)).as_bytes());
            });
            let stack = Stack::start(plan_with(annotations.clone(), &[addr]));
            assert_eq!(stack.get(via, "/").status(), status, "{via:?} {annotations}, a header of {size}");
        }
    }
}
