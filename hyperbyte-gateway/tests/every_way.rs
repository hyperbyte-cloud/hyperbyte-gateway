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
use support::stack::{backend, read_body, reset, tls_connect, Ask, Stack, Via, Wire, EVERY_WAY};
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
        handle.set.store(Arc::new(BackendSet::new("x", endpoints.to_vec(), set.policy, set.protocol)));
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
        ] {
            assert_eq!(seen.matches(&format!("\r\n{line}\r\n")).count(), 1, "{via:?} {line}: {seen}");
        }
        assert!(!seen.contains("6.6.6.6") && !seen.contains("evil") && !seen.contains("666"), "{via:?}: {seen}");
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
                            while got.len() < dies_after {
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
                assert!(stored.iter().flatten().all(|n| *n == size), "{case}");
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
                            assert!(answer.broken.is_some(), "half an answer taken for a whole one: {case}");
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
                assert!(answer.broken.is_some(), "{via:?} {framing:?}, upload {upload}: {} {}", answer.status, answer.text());
            }
        }
    }
}

// --- Protocols ---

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
