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
    let addr = backend(false, |sock, _, _| {
        std::thread::sleep(Duration::from_millis(2500));
        let _ = sock.write_all(OK2);
    });
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![addr], 443);
    plan.client_idle_timeout = Duration::from_secs(1);
    let stack = Stack::start(plan);
    on_a_runtime(async {
        let mut client = h2_connect(stack.https, "a").await;
        let (answer, _) = client.send_request(http::Request::get("https://a/").body(()).unwrap(), true).unwrap();
        assert_eq!(answer.await.expect("a request in progress is not idleness").status(), 200);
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
