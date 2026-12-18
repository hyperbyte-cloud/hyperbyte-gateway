//! Requests handed from the fast engine's HTTPS listener to Pingora keep their scheme:
//! Pingora believes X-Hb-Forwarded-Proto only on the local handoff socket.

use std::io::{Read, Write};
use std::time::Duration;

mod support;
use support::{plan_for_ingresses, start_pingora, start_pingora_uds, RecordingOrigin, OK2};

fn plan(origin: &RecordingOrigin) -> hyperbyte_gateway::plan::Plan {
    let path = serde_json::json!({"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    plan_for_ingresses(
        serde_json::json!([{"metadata": {"name": "s", "namespace": "shop"},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [path]}}]}}]),
        origin.addr(),
    )
}

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nX-Hb-Forwarded-Proto: https\r\nConnection: close\r\n\r\n";

fn finish(mut s: impl Read + Write) {
    s.write_all(REQUEST).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[test]
fn the_handoff_socket_carries_the_https_scheme() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let dir = support::temp_dir("handoff-scheme");
    let sock = dir.join("h1.sock");
    start_pingora_uds(plan(&origin), &sock);
    let s = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    finish(s);
    let seen = origin.received_text();
    assert!(seen.contains("X-Forwarded-Proto: https\r\n"), "{seen}");
    assert!(!seen.to_ascii_lowercase().contains("x-hb-forwarded-proto"), "{seen}");
}

#[test]
fn a_tcp_client_cannot_claim_https() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_pingora(plan(&origin));
    let s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    finish(s);
    let seen = origin.received_text();
    assert!(seen.contains("X-Forwarded-Proto: http\r\n"), "{seen}");
    assert!(!seen.to_ascii_lowercase().contains("x-hb-forwarded-proto"), "{seen}");
}
