//! HTTPS HTTP/1.1 served by the fast engine itself: TLS on the same per-thread event loop
//! as cleartext HTTP/1, with certificates chosen by SNI from the plan.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use hyperbyte_gateway::controller::ca::Ca;
use hyperbyte_gateway::plan::{CertifiedKey, Plan};
use hyperbyte_gateway::runtime::{serve_http_with, tls_acceptor, ServeOptions};
use hyperbyte_gateway::{share, static_plan};

mod support;
use support::{free_port, RecordingOrigin, OK2};

fn cert(host: &str) -> Arc<CertifiedKey> {
    let (crt, key) = Ca::generate().unwrap().issue_server(&[host.to_string()]).unwrap();
    Arc::new(CertifiedKey::from_pem(&crt, &key).unwrap())
}

/// A TLS route for `host` to `origin`. `redirect`: the plan's HTTP to HTTPS redirect.
fn tls_plan(origin: &RecordingOrigin, hosts: &[&str], https_port: u16, redirect: bool) -> Plan {
    let mut plan = static_plan(hosts[0], "/", vec![origin.addr()], https_port);
    if let Some(route) = plan.hosts.first_mut() {
        route.tls = true;
        // static_plan pins each path to no redirect; let the plan-wide setting decide.
        route.paths.iter_mut().for_each(|p| p.ssl_redirect = None);
    }
    plan.ssl_redirect = redirect;
    for host in hosts {
        plan.certs.insert(host.to_string(), cert(host));
    }
    plan
}

fn start(plan: Plan) -> u16 {
    let port = free_port();
    let shared = share(plan);
    let opts = ServeOptions { tls: Some(tls_acceptor(Arc::clone(&shared)).unwrap()), ..ServeOptions::default() };
    serve_http_with(shared, port, 1, opts).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(std::time::Instant::now() < deadline, "no listener on {port}");
        std::thread::sleep(Duration::from_millis(10));
    }
    port
}

fn connect(port: u16, sni: &str) -> openssl::ssl::SslStream<TcpStream> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.set_alpn_protos(b"\x08http/1.1").unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    b.build().configure().unwrap().connect(sni, tcp).unwrap()
}

/// One request on `s`; returns the response head and body (Content-Length bodies only).
fn get(s: &mut impl ReadWrite, host: &str) -> (String, Vec<u8>) {
    write!(s, "GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let len = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                .unwrap_or(0);
            if buf.len() >= end + 4 + len {
                return (head, buf[end + 4..end + 4 + len].to_vec());
            }
        }
        let n = s.read(&mut tmp).unwrap();
        assert!(n > 0, "connection closed: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&tmp[..n]);
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

#[test]
fn https_requests_are_served_with_keepalive_and_https_forwarded_headers() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let https_port = free_port();
    let port = start(tls_plan(&origin, &["example.com"], https_port, false));
    let mut s = connect(port, "example.com");
    for _ in 0..2 {
        let (head, body) = get(&mut s, "example.com");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, b"ok");
    }
    let seen = origin.received_text();
    assert!(seen.contains("X-Forwarded-Proto: https\r\n"), "{seen}");
    assert!(seen.contains(&format!("X-Forwarded-Port: {https_port}\r\n")), "{seen}");
    assert_eq!(origin.connections(), 1, "keep-alive upstream");
}

#[test]
fn no_https_redirect_on_an_encrypted_connection() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let https_port = free_port();
    // The same plan redirects cleartext HTTP to HTTPS...
    let plain = support::start_fast(tls_plan(&origin, &["example.com"], https_port, true));
    let (head, _) = get(&mut TcpStream::connect(("127.0.0.1", plain)).unwrap(), "example.com");
    assert!(head.starts_with("HTTP/1.1 308"), "cleartext is redirected: {head}");
    // ...and serves the request when it already arrived over TLS.
    let port = start(tls_plan(&origin, &["example.com"], https_port, true));
    let (head, _) = get(&mut connect(port, "example.com"), "example.com");
    assert!(head.starts_with("HTTP/1.1 200"), "already HTTPS: {head}");
}

#[test]
fn the_certificate_follows_sni_from_the_plan() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start(tls_plan(&origin, &["a.example.com", "b.example.com"], free_port(), false));
    for host in ["a.example.com", "b.example.com"] {
        let s = connect(port, host);
        let cert = s.ssl().peer_certificate().expect("a certificate");
        let names: Vec<String> = cert.subject_alt_names().unwrap().iter().filter_map(|n| n.dnsname().map(str::to_string)).collect();
        assert_eq!(names, [host]);
    }
}

#[test]
fn plain_http_on_the_tls_port_is_not_served() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start(tls_plan(&origin, &["example.com"], free_port(), false));
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(!String::from_utf8_lossy(&out).contains("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&out));
    assert_eq!(origin.connections(), 0);
}

/// Many requests in one TLS record, and records that end inside a request: what OpenSSL holds
/// already, no event will announce.
#[test]
fn requests_that_share_records_are_all_answered() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start(tls_plan(&origin, &["example.com"], free_port(), false));
    let mut s = connect(port, "example.com");
    s.get_ref().set_nodelay(true).unwrap();
    let all = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".repeat(50);
    for size in [all.len(), 1000, 37, 7] {
        for record in all.chunks(size) {
            s.write_all(record).unwrap();
        }
        let (mut got, mut buf) = (Vec::new(), [0; 4096]);
        while got.windows(6).filter(|w| w == b"\r\n\r\nok").count() < 50 {
            let n = s.read(&mut buf).unwrap_or_else(|e| panic!("records of {size}: {e} after {} bytes", got.len()));
            assert!(n > 0, "records of {size}: closed after {} bytes", got.len());
            got.extend_from_slice(&buf[..n]);
        }
    }
}

/// Bodies larger than any buffer on the way, in records of every size.
#[test]
fn uploads_arrive_whole_whatever_their_records() {
    let echo = support::stack::backend(false, |sock, head, got| {
        let Some(body) = support::stack::read_body(sock, &head, got) else { return };
        let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
        let _ = sock.write_all(&body);
    });
    let mut plan = static_plan("example.com", "/", vec![echo], 443);
    plan.certs.insert("example.com".into(), cert("example.com"));
    let port = start(plan);
    for (size, record) in [(700_000, 16_384), (700_000, 16_000), (300_000, 5_000), (40_000, 100), (3_000, 1)] {
        let body: Vec<u8> = (0..size as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        let mut s = connect(port, "example.com");
        write!(s, "POST / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: {size}\r\n\r\n").unwrap();
        for piece in body.chunks(record) {
            s.write_all(piece).unwrap();
        }
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 200") && resp.ends_with(&body), "{size} in records of {record}: {} bytes", resp.len());
    }
}
