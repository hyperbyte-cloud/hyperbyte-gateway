//! Memory bound of the port-80 engine. Its own test binary: RSS is per process, and the
//! other end-to-end tests (10,000 idle connections) would inflate it.

mod support;

use std::io::{Read, Write};
use std::thread;
use std::time::Duration;

use hyperbyte_gateway::static_plan;
use support::*;

#[test]
fn large_close_delimited_body_stays_bounded() {
    const TOTAL: usize = 64 * 1024 * 1024;
    let origin = RecordingOrigin::with_handler(|_, _, sock| {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        let piece = vec![b'y'; 64 * 1024];
        for _ in 0..TOTAL / piece.len() {
            if sock.write_all(&piece).is_err() {
                break;
            }
        }
        false
    });
    let port = start_fast(static_plan("a", "/", vec![origin.addr()], 443));
    let mut sock = connect(port);
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let before = rss_kb();
    let mut seen = 0usize;
    let mut peak = before;
    let mut tmp = vec![0u8; 64 * 1024];
    while seen < TOTAL {
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0, "closed after {seen} bytes");
        seen += tmp[..n].iter().filter(|b| **b == b'y').count();
        peak = peak.max(rss_kb());
        thread::sleep(Duration::from_micros(200));
    }
    assert!(peak - before < 16 * 1024, "RSS grew {} KiB", peak - before);
}

