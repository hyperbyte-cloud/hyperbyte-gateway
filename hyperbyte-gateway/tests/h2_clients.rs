//! HTTP/2 clients that hold on to what they were given.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod support;
use support::stack::{backend, h2_connect, Stack};
use support::*;

fn on_a_runtime<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(work)
}

/// A client that stops reading fills its window; the backend must not wait for it for ever.
#[test]
fn a_client_that_stops_reading_is_given_up() {
    let busy = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&busy);
    let addr = backend(false, move |sock, _, _| {
        count.fetch_add(1, Ordering::SeqCst);
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n");
        while sock.write_all(&[b'x'; 65536]).is_ok() {}
        count.fetch_sub(1, Ordering::SeqCst);
    });
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![addr], 443);
    plan.client_send_timeout = Duration::from_secs(1);
    let stack = Stack::start(plan);
    on_a_runtime(async {
        let mut client = h2_connect(stack.https, "a").await;
        let (answer, _) = client.send_request(http::Request::get("https://a/").body(()).unwrap(), true).unwrap();
        let _unread = answer.await.unwrap();
        assert_eq!(busy.load(Ordering::SeqCst), 1);
        let started = Instant::now();
        while busy.load(Ordering::SeqCst) > 0 {
            assert!(started.elapsed() < Duration::from_secs(8), "the backend is still held");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(started.elapsed() > Duration::from_millis(500), "{:?}", started.elapsed());
    });
}

/// A slow reader is not one that has stopped.
#[test]
fn a_slow_reader_gets_everything() {
    const SIZE: usize = 400_000;
    let addr = backend(false, |sock, _, _| {
        let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n").as_bytes());
        let _ = sock.write_all(&vec![b'x'; SIZE]);
    });
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![addr], 443);
    plan.client_send_timeout = Duration::from_secs(1);
    let stack = Stack::start(plan);
    on_a_runtime(async {
        let mut client = h2_connect(stack.https, "a").await;
        let (answer, _) = client.send_request(http::Request::get("https://a/").body(()).unwrap(), true).unwrap();
        let mut body = answer.await.unwrap().into_body();
        let (mut got, started) = (0, Instant::now());
        while let Some(piece) = body.data().await {
            let piece = piece.expect("not cut off");
            got += piece.len();
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = body.flow_control().release_capacity(piece.len());
        }
        assert_eq!(got, SIZE);
        assert!(started.elapsed() > Duration::from_secs(2), "slow enough to matter: {:?}", started.elapsed());
    });
}

#[test]
fn an_idle_connection_is_closed_and_a_busy_one_is_not() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let addr = backend(false, move |sock, _, _| {
        if first.swap(false, Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2500));
        }
        let _ = sock.write_all(OK2);
    });
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![addr], 443);
    plan.client_idle_timeout = Duration::from_secs(1);
    let stack = Stack::start(plan);
    on_a_runtime(async {
        let mut client = h2_connect(stack.https, "a").await;
        let (answer, _) = client.send_request(http::Request::get("https://a/").body(()).unwrap(), true).unwrap();
        assert_eq!(answer.await.expect("a request in progress is not idleness").status(), 200);
        // Nor is a connection idle that had a request a moment ago.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let mut client = client.clone().ready().await.expect("still in use");
            let (answer, _) = client.send_request(http::Request::get("https://a/").body(()).unwrap(), true).unwrap();
            assert_eq!(answer.await.expect("still in use").status(), 200);
        }
        let started = Instant::now();
        while client.clone().ready().await.is_ok() {
            assert!(started.elapsed() < Duration::from_secs(6), "still open");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(started.elapsed() > Duration::from_millis(500), "{:?}", started.elapsed());
    });
}

/// It is the client that fell silent: its backend stays in rotation, and nobody else is
/// asked for the same answer.
#[test]
fn a_silent_client_does_not_count_against_its_backend() {
    let asked = Arc::new(AtomicUsize::new(0));
    let make = |name: &'static str| {
        let asked = Arc::clone(&asked);
        backend(false, move |sock, head, _| {
            asked.fetch_add(1, Ordering::SeqCst);
            if head.starts_with("GET /big") {
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n");
                while sock.write_all(&[b'x'; 65536]).is_ok() {}
            } else {
                let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{name}").as_bytes());
            }
        })
    };
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![make("1"), make("2")], 443);
    plan.client_send_timeout = Duration::from_secs(1);
    let stack = Stack::start(plan);
    on_a_runtime(async {
        let mut client = h2_connect(stack.https, "a").await;
        let (answer, _) = client.send_request(http::Request::get("https://a/big").body(()).unwrap(), true).unwrap();
        let _unread = answer.await.unwrap();
        tokio::time::sleep(Duration::from_millis(2500)).await;
    });
    assert_eq!(asked.load(Ordering::SeqCst), 1, "not asked of another backend");
    let mut served: Vec<String> = (0..10).map(|_| stack.get(support::stack::Via::H2, "/").text()).collect();
    served.sort();
    assert_eq!(served.concat(), "1111122222", "both take their turns");
}

fn get_raw(port: u16, path: &str) -> Vec<u8> {
    ask_raw(port, &[(":method", "GET"), (":scheme", "https"), (":path", path), (":authority", "a")])
}

/// One request, its header block written by hand: client libraries tidy requests up.
fn ask_raw(port: u16, fields: &[(&str, &str)]) -> Vec<u8> {
    use std::io::{Read, Write};
    let frame = |kind: u8, flags: u8, stream: u32, body: &[u8]| {
        let mut out = (body.len() as u32).to_be_bytes()[1..].to_vec();
        out.extend([kind, flags]);
        out.extend(stream.to_be_bytes());
        out.extend(body);
        out
    };
    // Literal fields without indexing, nothing compressed.
    let text = |s: &str| [&[s.len() as u8], s.as_bytes()].concat();
    let block: Vec<u8> = fields.iter().flat_map(|(name, value)| [vec![0], text(name), text(value)].concat()).collect();
    let mut sock = support::stack::tls_connect(port, "a", b"\x02h2");
    sock.get_ref().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
    sock.write_all(&[frame(4, 0, 0, b""), frame(1, 0x05, 1, &block)].concat()).unwrap();
    let mut got = Vec::new();
    loop {
        let mut head = [0; 9];
        if sock.read_exact(&mut head).is_err() {
            return got;
        }
        let mut body = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
        sock.read_exact(&mut body).unwrap();
        let ends = head[4] & 1 == 1 && head[8] == 1 && head[3] <= 1;
        if head[3] == 1 {
            got = body;
        }
        if ends || matches!(head[3], 3 | 7) {
            return got;
        }
    }
}

/// `:path` has to start with a slash; what does not must not reach a backend as it is.
#[test]
fn a_path_without_its_slash_is_refused() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let addr = backend(false, move |sock, head, _| {
        log.lock().unwrap().push(head.lines().next().unwrap_or_default().to_string());
        let _ = sock.write_all(OK2);
    });
    let stack = Stack::start(hyperbyte_gateway::static_plan("a", "/", vec![addr], 443));
    get_raw(stack.https, "/fine?x=1");
    for path in ["?x=1", "x", "*", "a:80", "http://a", "http://a?x=1", ""] {
        get_raw(stack.https, path);
    }
    assert_eq!(*seen.lock().unwrap(), ["GET /fine?x=1 HTTP/1.1"]);
}

/// The host a route is chosen for is the host the backend is told.
#[test]
fn authority_and_host_do_not_disagree() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let addr = backend(false, move |sock, head, _| {
        log.lock().unwrap().push(head.lines().filter(|l| l.to_lowercase().starts_with("host:")).collect::<Vec<_>>().join("|"));
        let _ = sock.write_all(OK2);
    });
    let stack = Stack::start(hyperbyte_gateway::static_plan("a", "/", vec![addr], 443));
    let ask = |hosts: &[(&str, &str)]| {
        ask_raw(stack.https, &[&[(":method", "GET"), (":scheme", "https"), (":path", "/")][..], hosts].concat());
        std::mem::take(&mut *seen.lock().unwrap())
    };
    assert_eq!(ask(&[(":authority", "a")]), ["Host: a"]);
    assert_eq!(ask(&[("host", "a")]), ["Host: a"]);
    assert_eq!(ask(&[(":authority", "a"), ("host", "a")]), ["Host: a"]);
    for refused in [
        &[(":authority", "a"), ("host", "b")][..],
        &[(":authority", "b"), ("host", "a")],
        &[("host", "a"), ("host", "b")],
        &[("host", "b"), ("host", "a")],
        &[(":authority", "a"), ("host", "")],
        &[(":authority", ""), ("host", "a")],
        &[(":authority", "x@a")],
        &[],
    ] {
        assert!(ask(refused).is_empty(), "{refused:?}");
    }
}
