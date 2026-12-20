//! HTTPS and HTTP/2 through the binary, and the property that makes it as cheap as
//! nginx: one connection is served by one worker thread. Spreading a connection's
//! streams over every thread costs a cross-thread wakeup per request (measured: 3x the
//! CPU per request of nginx for the same traffic).

use std::process::{Command, Stdio};
use std::time::Duration;

use hyperbyte_gateway::controller::ca::Ca;

mod support;

struct Guard(std::process::Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// CPU ticks per thread of `pid` whose name starts with `prefix`.
fn thread_ticks(pid: u32, prefix: &str) -> std::collections::HashMap<String, u64> {
    let mut out = std::collections::HashMap::new();
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap().flatten() {
        let name = std::fs::read_to_string(task.path().join("comm")).unwrap_or_default();
        if !name.starts_with(prefix) {
            continue;
        }
        let stat = std::fs::read_to_string(task.path().join("stat")).unwrap_or_default();
        let fields: Vec<&str> = stat.rsplit_once(") ").map(|(_, rest)| rest).unwrap_or("").split(' ').collect();
        let ticks = fields.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
            + fields.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        out.insert(task.file_name().to_string_lossy().into_owned(), ticks);
    }
    out
}

struct Gateway {
    https: u16,
    pid: u32,
    _guard: Guard,
    origin: support::RecordingOrigin,
}

fn gateway(threads: usize) -> Gateway {
    gateway_with(threads, "pingora")
}

/// The binary with `--https-engine engine`.
fn gateway_with(threads: usize, engine: &str) -> Gateway {
    let origin = support::RecordingOrigin::start(vec![support::OK2.to_vec()]);
    let dir = support::temp_dir("h2-affinity");
    let (http, https, health) = (support::free_port(), support::free_port(), support::free_port());
    let (crt, key) = Ca::generate().unwrap().issue_server(&["example.com".into()]).unwrap();
    let (crt_path, key_path) = (dir.join(format!("{https}.crt")), dir.join(format!("{https}.key")));
    std::fs::write(&crt_path, crt).unwrap();
    std::fs::write(&key_path, key).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
        .args(["--static-mode", "--threads", &threads.to_string(), "--host", "example.com", "--https-engine", engine])
        .args(["--http-port", &http.to_string(), "--https-port", &https.to_string(), "--healthz-port", &health.to_string()])
        .arg("--upstream")
        .arg(origin.addr().to_string())
        .arg("--tls-cert")
        .arg(&crt_path)
        .arg("--tls-key")
        .arg(&key_path)
        .arg("--handoff-socket")
        .arg(dir.join(format!("h1-{https}.sock")))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let guard = Guard(child);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", https)).is_err() {
        assert!(std::time::Instant::now() < deadline, "no HTTPS listener");
        std::thread::sleep(Duration::from_millis(20));
    }
    Gateway { https, pid, _guard: guard, origin }
}

async fn tls(port: u16, alpn: &[u8]) -> pingora::tls::tokio_ssl::SslStream<tokio::net::TcpStream> {
    tls_sni(port, alpn, true).await
}

async fn tls_sni(port: u16, alpn: &[u8], sni: bool) -> pingora::tls::tokio_ssl::SslStream<tokio::net::TcpStream> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.set_alpn_protos(alpn).unwrap();
    let mut config = b.build().configure().unwrap();
    config.set_use_server_name_indication(sni);
    config.set_verify_hostname(false);
    let ssl = config.into_ssl("example.com").unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut stream = pingora::tls::tokio_ssl::SslStream::new(ssl, tcp).unwrap();
    std::pin::Pin::new(&mut stream).connect().await.unwrap();
    stream
}

async fn h1_over_tls(port: u16, sni: bool) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tls_sni(port, b"\x08http/1.1", sni).await;
    assert_eq!(s.ssl().selected_alpn_protocol(), Some(&b"http/1.1"[..]));
    s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.ok();
    out
}

/// One GET over a new HTTP/2 connection that sits idle for `idle` after the handshake.
async fn h2_request_after_idle(port: u16, idle: Duration) -> u16 {
    let stream = tls(port, b"\x02h2").await;
    let (client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    tokio::time::sleep(idle).await;
    let mut client = client.ready().await.expect("connection still open after idling");
    let (resp, _) = client.send_request(http::Request::get("https://example.com/").body(()).unwrap(), true).unwrap();
    resp.await.expect("request answered").status().as_u16()
}

/// `total` GET requests over one HTTP/2 connection, `concurrent` streams at a time.
/// Returns how many answered 200 with body "ok".
async fn h2_requests(port: u16, total: usize, concurrent: usize) -> usize {
    let stream = tls(port, b"\x02h2").await;
    assert_eq!(stream.ssl().selected_alpn_protocol(), Some(&b"h2"[..]), "the gateway offers h2");
    let (client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let mut ok = 0;
    let mut sent = 0;
    while sent < total {
        let mut batch = Vec::new();
        for _ in 0..concurrent.min(total - sent) {
            let mut client = client.clone().ready().await.unwrap();
            let req = http::Request::get("https://example.com/").body(()).unwrap();
            let (resp, _) = client.send_request(req, true).unwrap();
            batch.push(resp);
            sent += 1;
        }
        for resp in batch {
            let resp = resp.await.unwrap();
            let status = resp.status();
            let mut body = resp.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                let _ = body.flow_control().release_capacity(chunk.len());
                bytes.extend_from_slice(&chunk);
            }
            if status == 200 && bytes == b"ok" {
                ok += 1;
            }
        }
    }
    ok
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn https_serves_http1_and_http2() {
    let gw = gateway(2);
    let rt = runtime();
    assert_eq!(rt.block_on(h2_requests(gw.https, 50, 10)), 50);
    let status = rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tls(gw.https, b"\x08http/1.1").await;
        s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.ok();
        out
    });
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
}

#[test]
fn one_http2_connection_is_served_by_one_thread() {
    let gw = gateway(4);
    let rt = runtime();
    rt.block_on(h2_requests(gw.https, 50, 10));
    let before = thread_ticks(gw.pid, "Pingora HTTP");
    assert!(before.len() >= 4, "found the proxy's worker threads: {before:?}");
    assert_eq!(rt.block_on(h2_requests(gw.https, 4000, 32)), 4000);
    let after = thread_ticks(gw.pid, "Pingora HTTP");
    let used: Vec<u64> = after.iter().map(|(tid, t)| t - before.get(tid).copied().unwrap_or(0)).collect();
    let total: u64 = used.iter().sum();
    let busiest = used.iter().copied().max().unwrap_or(0);
    assert!(total >= 20, "enough CPU to measure: {total} ticks");
    assert!(busiest * 10 >= total * 9, "one thread should do the work, like an nginx worker; per-thread ticks {used:?}");
}

#[test]
fn upstream_connections_are_reused_across_requests() {
    let gw = gateway(2);
    let rt = runtime();
    assert_eq!(rt.block_on(h2_requests(gw.https, 20, 1)), 20);
    assert_eq!(gw.origin.connections(), 1, "one connection, one thread: every request reuses the same upstream connection");
}

#[test]
fn fast_https_engine_serves_http1_and_hands_http2_to_pingora() {
    let gw = gateway_with(2, "fast");
    let rt = runtime();
    assert!(rt.block_on(h1_over_tls(gw.https, true)).starts_with("HTTP/1.1 200"));
    assert_eq!(rt.block_on(h2_requests(gw.https, 50, 10)), 50, "h2 clients still get HTTP/2");
}

#[test]
fn fast_https_engine_serves_a_client_without_sni_with_the_default_certificate() {
    let gw = gateway_with(2, "fast");
    let out = runtime().block_on(h1_over_tls(gw.https, false));
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[test]
fn a_handed_off_http2_connection_is_served_by_one_thread() {
    let gw = gateway_with(4, "fast");
    let rt = runtime();
    rt.block_on(h2_requests(gw.https, 50, 10));
    let before = thread_ticks(gw.pid, "BG HTTP/2");
    assert!(before.len() >= 4, "found the handoff threads: {before:?}");
    assert_eq!(rt.block_on(h2_requests(gw.https, 4000, 32)), 4000);
    let after = thread_ticks(gw.pid, "BG HTTP/2");
    let used: Vec<u64> = after.iter().map(|(tid, t)| t - before.get(tid).copied().unwrap_or(0)).collect();
    let total: u64 = used.iter().sum();
    let busiest = used.iter().copied().max().unwrap_or(0);
    assert!(total >= 20, "enough CPU to measure: {total} ticks");
    assert!(busiest * 10 >= total * 9, "per-thread ticks {used:?}");
}

#[test]
fn a_connection_opened_after_sigterm_is_not_told_to_go_away() {
    // The handoff gave each new connection the already-signalled shutdown watch, so
    // Pingora sent GOAWAY at once; quick requests slipped in before the final GOAWAY,
    // which hid the bug on fast machines. An idle second makes it deterministic.
    let gw = gateway_with(2, "fast");
    let rt = runtime();
    // One request first: the HTTPS port can accept before Pingora has installed its
    // SIGTERM handler, and a signal in that window ends the process outright.
    assert_eq!(rt.block_on(h2_requests(gw.https, 1, 1)), 1);
    Command::new("kill").args(["-TERM", &gw.pid.to_string()]).status().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(rt.block_on(h2_request_after_idle(gw.https, Duration::from_secs(1))), 200);
}

#[test]
fn http2_is_still_served_during_the_shutdown_grace_period() {
    // Kubernetes keeps routing new connections to a terminating pod until the endpoint
    // removal propagates; like HTTP/1, HTTP/2 must be served until the process exits.
    let gw = gateway_with(2, "fast");
    let rt = runtime();
    assert_eq!(rt.block_on(h2_requests(gw.https, 5, 5)), 5);
    Command::new("kill").args(["-TERM", &gw.pid.to_string()]).status().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(rt.block_on(h2_requests(gw.https, 5, 5)), 5, "a new HTTP/2 connection after SIGTERM");
    assert!(rt.block_on(h1_over_tls(gw.https, true)).starts_with("HTTP/1.1 200"), "and HTTP/1.1 over TLS");
}
