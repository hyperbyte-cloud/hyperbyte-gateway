//! Idle connections must not slow active ones. Its own test binary: it opens 10,000
//! sockets, which would load every other test running beside it.

mod support;

use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use hyperbyte_gateway::static_plan;
use support::*;

#[test]
fn idle_connections_do_not_slow_active_ones() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_fast(static_plan("a", "/", vec![origin.addr()], 443));
    let idle: Vec<std::net::TcpStream> = (0..10_000).map(|_| connect(port)).collect();
    thread::sleep(Duration::from_millis(300));
    let mut sock = connect(port);
    let mut pending = Vec::new();
    // The best of a few rounds: a busy machine slows some of them, a fault all of them.
    let took = (0..5).map(|_| {
        let start = Instant::now();
        for _ in 0..2_000 {
            sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
            let (head, _) = read_response(&mut sock, &mut pending);
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            if head.contains("Connection: close") {
                // keep-alive-requests (1000) reached.
                sock = connect(port);
            }
        }
        start.elapsed()
    });
    let took = took.min().unwrap();
    drop(idle);
    assert!(took < Duration::from_secs(1), "2000 requests beside 10000 idle connections took {took:?}");
}
