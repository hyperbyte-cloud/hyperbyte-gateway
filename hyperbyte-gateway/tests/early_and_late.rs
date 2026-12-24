//! Clients and backends that stop early, answer early or fall behind.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use hyperbyte_gateway::plan::Plan;
use serde_json::json;

mod support;
use support::*;

/// A backend that runs `serve` on each connection once the request head is in, with what
/// came after the head.
fn backend(serve: impl Fn(TcpStream, Vec<u8>) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = std::sync::Arc::new(serve);
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let serve = std::sync::Arc::clone(&serve);
            thread::spawn(move || {
                let (mut got, mut buf) = (Vec::new(), [0; 4096]);
                loop {
                    if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        return serve(sock, got.split_off(end + 4));
                    }
                    match sock.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
            });
        }
    });
    addr
}

fn plan(annotations: serde_json::Value, origin: SocketAddr) -> Plan {
    let annotations: serde_json::Map<String, serde_json::Value> =
        annotations.as_object().unwrap().iter().map(|(k, v)| (format!("nginx.ingress.kubernetes.io/{k}"), v.clone())).collect();
    plan_for_ingresses(
        json!([{
            "metadata": {"name": "a", "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}
        }]),
        origin,
    )
}

fn client(port: u16) -> TcpStream {
    let sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    sock
}

fn post(size: usize) -> Vec<u8> {
    format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {size}\r\n\r\n").into_bytes()
}

#[test]
fn the_last_message_of_a_websocket_arrives() {
    let (sent, received) = mpsc::channel();
    let addr = backend(move |mut sock, mut got| {
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
        let _ = sock.read_to_end(&mut got);
        sent.send(got).unwrap();
    });
    let port = start_fast(plan(json!({}), addr));
    for size in [12, 300_000] {
        for _ in 0..20 {
            let mut sock = client(port);
            sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
            let mut head = [0; 12];
            sock.read_exact(&mut head).unwrap();
            assert_eq!(&head, b"HTTP/1.1 101");
            sock.write_all(&vec![b'm'; size]).unwrap();
            sock.shutdown(Shutdown::Write).unwrap();
            let got = received.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(got.len(), size, "all of the message");
        }
    }
}

/// The backend refuses without reading the body, then closes: writing on fails while its
/// answer is already here.
#[test]
fn a_backends_early_answer_reaches_the_client() {
    let addr = backend(|mut sock, _| {
        let _ = sock.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope");
    });
    let port = start_fast(plan(json!({"proxy-body-size": "0"}), addr));
    for round in 0..20 {
        let mut sock = client(port);
        let mut request = post(1_000_000);
        request.resize(request.len() + 1_000_000, b'x');
        let _ = sock.write_all(&request);
        let mut resp = Vec::new();
        let _ = sock.read_to_end(&mut resp);
        let resp = text(&resp);
        assert!(resp.starts_with("HTTP/1.1 401") && resp.ends_with("nope"), "round {round}: {resp:?}");
    }
}

/// The connection cannot be used again after such an answer, so the answer has to say so:
/// otherwise the client's next request goes to a closed connection.
#[test]
fn an_answer_that_overtakes_its_upload_says_the_connection_ends() {
    let early = backend(|mut sock, _| {
        let _ = sock.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nnope");
        std::thread::sleep(Duration::from_millis(300));
    });
    let after_all = backend(|mut sock, got| {
        let (mut have, mut buf) = (got.len(), [0; 65536]);
        while have < 1_000_000 {
            match sock.read(&mut buf) {
                Ok(n) if n > 0 => have += n,
                _ => return,
            }
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    for (addr, status, connection) in [(early, "401", "close"), (after_all, "200", "keep-alive")] {
        let port = start_fast(plan(json!({"proxy-body-size": "0"}), addr));
        let mut sock = client(port);
        sock.write_all(&post(1_000_000)).unwrap();
        sock.write_all(&[b'x'; 500_000]).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let _ = sock.write_all(&[b'x'; 500_000]);
        let mut resp = [0; 4096];
        let n = sock.read(&mut resp).unwrap();
        let resp = text(&resp[..n]);
        assert!(resp.contains(status) && resp.contains(&format!("Connection: {connection}\r\n")), "{status}: {resp:?}");
    }
}

#[test]
fn a_refusal_reaches_a_client_that_is_still_sending() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_fast(plan(json!({}), origin.addr()));
    for round in 0..5 {
        let mut sock = client(port);
        sock.write_all(&post(20_000_000)).unwrap();
        let block = vec![b'x'; 100_000];
        for sent in 0..200 {
            sock.write_all(&block).unwrap_or_else(|err| panic!("round {round}: cut off after {sent} blocks: {err}"));
        }
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).unwrap();
        assert!(text(&resp).starts_with("HTTP/1.1 413"), "round {round}: {:?}", text(&resp));
    }
}

#[test]
fn read_timeout_does_not_count_while_the_client_is_behind() {
    const SIZE: usize = 30_000_000;
    let addr = backend(|mut sock, _| {
        let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n").as_bytes());
        let _ = sock.write_all(&vec![b'd'; SIZE]);
    });
    let port = start_fast(plan(json!({"proxy-read-timeout": "1"}), addr));
    let mut sock = client(port);
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").unwrap();
    thread::sleep(Duration::from_millis(3500));
    let mut resp = Vec::new();
    let _ = sock.read_to_end(&mut resp);
    assert_eq!(resp.iter().filter(|b| **b == b'd').count(), SIZE);
}

#[test]
fn read_timeout_does_not_count_while_the_client_is_sending() {
    let addr = backend(|mut sock, mut got| {
        let mut buf = vec![0; 65536];
        while got.len() < 200_000 {
            match sock.read(&mut buf) {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => return,
            }
        }
        let _ = sock.write_all(OK2);
    });
    let port = start_fast(plan(json!({"proxy-read-timeout": "1"}), addr));
    let mut sock = client(port);
    sock.write_all(&post(200_000)).unwrap();
    sock.write_all(&vec![b'x'; 150_000]).unwrap();
    thread::sleep(Duration::from_millis(3500));
    sock.write_all(&vec![b'x'; 50_000]).unwrap();
    let resp = text(&read_until_quiet(&mut sock));
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp:?}");
}

/// A backend that stops answering still times out.
#[test]
fn read_timeout_still_counts_for_a_silent_backend() {
    let addr = backend(|sock, _| {
        thread::sleep(Duration::from_secs(8));
        drop(sock);
    });
    let port = start_fast(plan(json!({"proxy-read-timeout": "1"}), addr));
    let mut sock = client(port);
    sock.write_all(&post(100_000)).unwrap();
    sock.write_all(&vec![b'x'; 100_000]).unwrap();
    let mut head = [0; 12];
    sock.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 504");
}

#[test]
fn a_limit_of_zero_is_no_limit() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let make = || plan(json!({"limit-connections": "0", "limit-rps": "0", "limit-rpm": "0"}), origin.addr());
    for (engine, port) in [("fast", start_fast(make())), ("pingora", start_pingora(make()))] {
        for i in 0..20 {
            let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", Duration::from_secs(2)));
            assert!(resp.starts_with("HTTP/1.1 200"), "{engine} request {i}: {resp}");
        }
    }
}

#[test]
fn both_engines_refuse_and_redirect_alike() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let cors = json!({"enable-cors": "true", "cors-allow-origin": "https://o.example", "force-ssl-redirect": "true"});
    let auth = json!({"auth-type": "basic", "auth-secret": "users", "proxy-body-size": "10"});
    let with_users = |origin| {
        use hyperbyte_gateway::plan::BasicAuth;
        let mut plan = plan(auth.clone(), origin);
        let rule = &mut plan.hosts[0].paths[0];
        rule.denied = false;
        rule.auth = Some(std::sync::Arc::new(BasicAuth::from_htpasswd("u:{SHA}0DPiKuNIrrVmD8IUCuw1hQxNqZc=\n")));
        plan
    };
    for (engine, redirecting, protected) in [
        ("fast", start_fast(plan(cors.clone(), origin.addr())), start_fast(with_users(origin.addr()))),
        ("pingora", start_pingora(plan(cors.clone(), origin.addr())), start_pingora(with_users(origin.addr()))),
    ] {
        let ask = |port, raw: &str| text(&exchange(port, raw.as_bytes(), Duration::from_secs(2))).to_lowercase();
        let resp = ask(redirecting, "GET /x HTTP/1.1\r\nHost: a\r\nOrigin: https://o.example\r\nConnection: close\r\n\r\n");
        assert!(resp.starts_with("http/1.1 308") && resp.contains("access-control-allow-origin: https://o.example"), "{engine}: {resp}");
        let resp = ask(protected, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 11\r\nConnection: close\r\n\r\nxxxxxxxxxxx");
        assert!(resp.starts_with("http/1.1 413"), "{engine}: size comes before the password: {resp}");
        let resp = ask(protected, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx");
        assert!(resp.starts_with("http/1.1 401"), "{engine}: {resp}");
    }
}

/// Without a length only the end of the connection ends a body, and a reset is not an end:
/// the client must not take what came before it for the whole.
#[test]
fn a_body_cut_off_by_a_reset_is_not_passed_off_as_complete() {
    for reset in [true, false] {
        let addr = backend(move |mut sock, _| {
            sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial").unwrap();
            thread::sleep(Duration::from_millis(300));
            if reset {
                socket2::SockRef::from(&sock).set_linger(Some(Duration::ZERO)).unwrap();
            }
        });
        let mut sock = client(start_fast(plan(json!({}), addr)));
        sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let _ = sock.read_to_end(&mut resp);
        let resp = text(&resp);
        assert!(resp.contains("partial"), "{resp:?}");
        assert_eq!(resp.ends_with("0\r\n\r\n"), !reset, "reset {reset}: {resp:?}");
    }
}

/// The backend may answer after the client's last word, but not take for ever.
#[test]
fn a_tunnel_ends_soon_after_its_client_stops() {
    let addr = backend(|mut sock, _| {
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n").unwrap();
        let _ = sock.read_to_end(&mut Vec::new());
        sock.write_all(b"goodbye").unwrap();
        thread::sleep(Duration::from_secs(20));
    });
    let mut sock = client(start_fast(plan(json!({}), addr)));
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n").unwrap();
    let mut head = [0; 12];
    sock.read_exact(&mut head).unwrap();
    sock.shutdown(Shutdown::Write).unwrap();
    let started = std::time::Instant::now();
    let mut rest = Vec::new();
    sock.read_to_end(&mut rest).expect("closed, not left open");
    assert!(rest.ends_with(b"goodbye"));
    assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
}

/// The same while the client is still sending: the failed write must not hide the reset.
#[test]
fn a_reset_during_an_upload_does_not_complete_the_answer() {
    let addr = backend(|mut sock, _| {
        sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial").unwrap();
        thread::sleep(Duration::from_millis(200));
        socket2::SockRef::from(&sock).set_linger(Some(Duration::ZERO)).unwrap();
    });
    let port = start_fast(plan(json!({"proxy-body-size": "0"}), addr));
    for round in 0..5 {
        let mut sock = client(port);
        sock.write_all(&post(100_000_000)).unwrap();
        let mut sender = sock.try_clone().unwrap();
        // Faster than the backend reads, so that a write is always waiting.
        let sending = thread::spawn(move || {
            for _ in 0..300 {
                if sender.write_all(&[b'x'; 60_000]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
        });
        let mut resp = Vec::new();
        let _ = sock.read_to_end(&mut resp);
        let _ = sock.shutdown(Shutdown::Both);
        sending.join().unwrap();
        let resp = text(&resp);
        assert!(resp.contains("partial") && !resp.ends_with("0\r\n\r\n"), "round {round}: {resp:?}");
    }
}

#[test]
fn an_early_answer_without_a_length_reaches_the_client() {
    let addr = backend(|mut sock, _| {
        let _ = sock.write_all(b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\nnope");
    });
    let port = start_fast(plan(json!({"proxy-body-size": "0"}), addr));
    for round in 0..20 {
        let mut sock = client(port);
        let mut request = post(300_000);
        request.resize(request.len() + 300_000, b'x');
        let _ = sock.write_all(&request);
        let mut resp = Vec::new();
        let _ = sock.read_to_end(&mut resp);
        let resp = text(&resp);
        assert!(resp.starts_with("HTTP/1.1 401") && resp.contains("nope"), "round {round}: {resp:?}");
    }
}

/// A backend's refusal, like the gateway's own, must survive what the client still sends.
#[test]
fn a_backends_refusal_reaches_a_client_that_is_still_sending() {
    let addr = backend(|mut sock, _| {
        let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope");
        thread::sleep(Duration::from_secs(5));
    });
    let port = start_fast(plan(json!({"proxy-body-size": "0"}), addr));
    let mut sock = client(port);
    sock.write_all(&post(20_000_000)).unwrap();
    for sent in 0..200 {
        sock.write_all(&vec![b'x'; 100_000]).unwrap_or_else(|err| panic!("cut off after {sent} blocks: {err}"));
    }
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).unwrap();
    assert!(text(&resp).starts_with("HTTP/1.1 403"), "{:?}", text(&resp));
}

/// Whether the gateway still holds its end of `sock`.
fn held_open(sock: &TcpStream, peer: u16) -> bool {
    // FIN_WAIT2 while it reads on; no longer listed once it has closed.
    let us = sock.local_addr().unwrap().port();
    let held = |table: &str| {
        std::fs::read_to_string(table).unwrap_or_default().lines().skip(1).any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let port = |field: &str| field.rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok());
            // An inode of 0 means no process has the socket any more.
            port(fields[1]) == Some(peer) && port(fields[2]) == Some(us) && fields[9] != "0"
        })
    };
    held("/proc/net/tcp") || held("/proc/net/tcp6")
}

/// Reading on is a courtesy with limits: for a client that falls silent, and one that never
/// finishes.
#[test]
fn a_refused_client_is_not_read_for_ever() {
    use hyperbyte_gateway::runtime::ServeOptions;
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let second = Duration::from_secs(1);
    let port = start_fast_with(
        plan(json!({}), origin.addr()),
        ServeOptions { lingering_timeout: 2 * second, lingering_time: 4 * second, ..ServeOptions::default() },
    );
    let ends_after = |every: Option<Duration>| {
        let mut sock = client(port);
        sock.write_all(&post(20_000_000)).unwrap();
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(9) {
            thread::sleep(every.unwrap_or(Duration::from_millis(100)));
            let gone = every.is_some() && sock.write_all(b"x").is_err();
            if gone || !held_open(&sock, port) {
                break;
            }
        }
        started.elapsed()
    };
    let silent = ends_after(None);
    assert!(silent > second && silent < 6 * second, "silent: {silent:?}");
    let trickling = ends_after(Some(Duration::from_millis(300)));
    assert!(trickling > 3 * second && trickling < 8 * second, "trickling: {trickling:?}");
}

#[test]
fn a_websockets_last_message_survives_a_careless_close() {
    // The client closes without having read everything, which resets the connection.
    let (sent, received) = mpsc::channel();
    let addr = backend(move |mut sock, mut got| {
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\nunread").unwrap();
        let _ = sock.read_to_end(&mut got);
        sent.send(got).unwrap();
    });
    let port = start_fast(plan(json!({}), addr));
    for round in 0..20 {
        let mut sock = client(port);
        sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n").unwrap();
        sock.read_exact(&mut [0; 12]).unwrap();
        thread::sleep(Duration::from_millis(20));
        sock.write_all(b"last message").unwrap();
        drop(sock);
        let got = received.recv_timeout(Duration::from_secs(8)).unwrap();
        assert_eq!(text(&got), "last message", "round {round}");
    }
}

/// The backend sends its last message and closes while the client keeps talking.
#[test]
fn a_tunnels_client_gets_the_backends_last_message() {
    const SIZE: usize = 200_000;
    let addr = backend(|mut sock, _| {
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n").unwrap();
        let mut reader = sock.try_clone().unwrap();
        thread::spawn(move || while reader.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {});
        thread::sleep(Duration::from_millis(100));
        let _ = sock.write_all(&vec![b'z'; SIZE]);
        // Not both ways: Linux resets a connection that is sent more after that, and what was
        // written but not yet delivered is lost before the gateway sees it.
        let _ = sock.shutdown(Shutdown::Write);
        thread::sleep(Duration::from_secs(2));
    });
    let port = start_fast(plan(json!({}), addr));
    for round in 0..5 {
        let mut sock = client(port);
        sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n").unwrap();
        let mut talker = sock.try_clone().unwrap();
        let talk = thread::spawn(move || {
            for _ in 0..100 {
                if talker.write_all(b"hello").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        thread::sleep(Duration::from_millis(400));
        let mut resp = Vec::new();
        let _ = sock.read_to_end(&mut resp);
        talk.join().unwrap();
        assert_eq!(resp.iter().filter(|b| **b == b'z').count(), SIZE, "round {round}");
    }
}

/// A client that asks for much and reads nothing holds a connection, a backend and memory.
#[test]
fn a_client_that_stops_reading_is_dropped() {
    let (told, heard) = mpsc::channel();
    let addr = backend(move |mut sock, _| {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n");
        while sock.write_all(&[b'x'; 65536]).is_ok() {}
        let _ = told.send(());
    });
    let options = hyperbyte_gateway::runtime::ServeOptions { send_timeout: Duration::from_secs(1), ..Default::default() };
    let mut sock = client(start_fast_with(plan(json!({}), addr), options));
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    heard.recv_timeout(Duration::from_secs(6)).expect("still held");
}

#[test]
fn a_backend_that_stops_reading_is_given_up() {
    let addr = backend(|sock, _| {
        thread::sleep(Duration::from_secs(10));
        drop(sock);
    });
    let port = start_fast(plan(json!({"proxy-body-size": "0", "proxy-send-timeout": "1", "proxy-read-timeout": "30"}), addr));
    let mut sock = client(port);
    sock.set_write_timeout(Some(Duration::from_millis(200))).unwrap();
    sock.write_all(&post(100_000_000)).unwrap();
    let started = std::time::Instant::now();
    // Until the sockets on the way are full.
    while sock.write_all(&[b'x'; 65536]).is_ok() {}
    let mut head = [0; 12];
    sock.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 504");
    assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
}

/// `proxy-read-timeout` ends a tunnel in which neither side has said anything for that long.
#[test]
fn an_idle_tunnel_ends_and_a_busy_one_does_not() {
    let addr = backend(|mut sock, _| {
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n").unwrap();
        while sock.read(&mut [0; 100]).is_ok_and(|n| n > 0) {}
    });
    let port = start_fast(plan(json!({"proxy-read-timeout": "2"}), addr));
    let mut sock = client(port);
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n").unwrap();
    sock.read_exact(&mut [0; 12]).unwrap();
    for _ in 0..10 {
        thread::sleep(Duration::from_millis(400));
        sock.write_all(b"still here").unwrap();
    }
    assert!(held_open(&sock, port), "4 s, but never 2 s of silence");
    let started = std::time::Instant::now();
    let _ = sock.read_to_end(&mut Vec::new());
    let took = started.elapsed();
    assert!(took > Duration::from_millis(1000) && took < Duration::from_secs(5), "{took:?}");
}

/// A short read is taken to have emptied the socket. When the end came along with the data
/// no further event says so, and waiting for one would wait for ever.
#[test]
fn an_end_that_comes_with_the_data_is_seen_at_once() {
    let addr = backend(|mut sock, _| {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it");
    });
    let port = start_fast(plan(json!({}), addr));
    let started = std::time::Instant::now();
    for round in 0..300 {
        let mut sock = client(port);
        sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).unwrap();
        assert!(text(&resp).ends_with("9\r\nall of it\r\n0\r\n\r\n"), "round {round}: {:?}", text(&resp));
    }
    assert!(started.elapsed() < Duration::from_secs(5), "{:?} for 300", started.elapsed());
}

#[test]
fn what_comes_in_many_small_pieces_arrives_whole() {
    let addr = backend(|mut sock, mut got| {
        sock.set_nodelay(true).unwrap();
        let mut buf = [0; 4096];
        while got.len() < 3000 {
            match sock.read(&mut buf) {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => return,
            }
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3000\r\nConnection: close\r\n\r\n");
        for piece in got.chunks(1 + got[0] as usize % 7) {
            let _ = sock.write_all(piece);
        }
    });
    let port = start_fast(plan(json!({}), addr));
    for round in 0..20u8 {
        let body: Vec<u8> = (0..3000u32).map(|i| (i as u8).wrapping_mul(31).wrapping_add(round)).collect();
        let mut sock = client(port);
        sock.set_nodelay(true).unwrap();
        for piece in [&b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 3000\r\n\r\n"[..], &body].concat().chunks(11) {
            sock.write_all(piece).unwrap();
        }
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 200") && resp.ends_with(&body), "round {round}");
    }
}
