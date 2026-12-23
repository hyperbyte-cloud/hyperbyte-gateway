//! An upload passes through; it is not kept. A test of its own process, which is what it
//! measures.

use std::io::{Read, Write};
use std::thread;

mod support;
use support::*;

#[test]
fn a_large_upload_does_not_stay_in_memory() {
    const SIZE: usize = 300_000_000;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let (mut buf, mut got) = (vec![0; 1 << 16], 0);
            while got < SIZE {
                match sock.read(&mut buf) {
                    Ok(n) if n > 0 => got += n,
                    _ => break,
                }
            }
            let _ = sock.write_all(OK2);
        }
    });
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![addr], 443);
    plan.body_limit = usize::MAX;
    let port = start_fast(plan);
    let block = vec![b'x'; 1 << 20];
    let before = rss_kb();
    let mut sock = connect(port);
    sock.write_all(format!("PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: {SIZE}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut left = SIZE;
    let mut most = 0;
    while left > 0 {
        left -= sock.write(&block[..left.min(block.len())]).unwrap();
        most = most.max(rss_kb());
    }
    assert!(text(&read_until_quiet(&mut sock)).starts_with("HTTP/1.1 200"));
    let grown = most.saturating_sub(before);
    assert!(grown < 30_000, "{grown} kB more for a {} kB upload", SIZE / 1000);
}
