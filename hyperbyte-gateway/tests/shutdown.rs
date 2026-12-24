//! SIGTERM: requests in progress finish, and clients are told to go elsewhere.

mod support;

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use support::*;

struct Gateway(Child);
impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Gateway {
    fn start(origin: std::net::SocketAddr, extra: &[&str]) -> (Self, u16) {
        Self::spawn(Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway")), origin, free_port(), extra)
    }

    fn start_with_https(origin: std::net::SocketAddr, https: u16, extra: &[&str]) -> (Self, u16) {
        Self::spawn(Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway")), origin, https, extra)
    }

    /// With at most `descriptors` open files.
    fn start_limited(origin: std::net::SocketAddr, descriptors: u32) -> (Self, u16) {
        let mut shell = Command::new("sh");
        shell.args(["-c", &format!("ulimit -n {descriptors}; exec \"$0\" \"$@\""), env!("CARGO_BIN_EXE_hyperbyte-gateway")]);
        Self::spawn(shell, origin, free_port(), &[])
    }

    fn spawn(mut command: Command, origin: std::net::SocketAddr, https: u16, extra: &[&str]) -> (Self, u16) {
        let (http, health) = (free_port(), free_port());
        let child = command
            .args(["--static-mode", "--threads", "2", "--host", "a", "--upstream", &origin.to_string()])
            .args(["--http-port", &http.to_string(), "--https-port", &https.to_string(), "--healthz-port", &health.to_string()])
            .arg("--handoff-socket")
            .arg(temp_dir("shutdown").join(format!("{http}.sock")))
            .args(extra)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let gateway = Gateway(child);
        // Pingora has installed the signal handler once the health port answers.
        let deadline = Instant::now() + Duration::from_secs(10);
        while [http, health].iter().any(|port| std::net::TcpStream::connect(("127.0.0.1", *port)).is_err()) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(300));
        (gateway, http)
    }

    fn terminate(&self) {
        assert!(Command::new("kill").args(["-TERM", &self.0.id().to_string()]).status().unwrap().success());
    }

    fn exits_within(&mut self, limit: Duration) -> Duration {
        let start = Instant::now();
        while self.0.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < limit, "still running after {limit:?}");
            thread::sleep(Duration::from_millis(20));
        }
        start.elapsed()
    }
}

/// Takes 7 s for /slow.
fn origin() -> RecordingOrigin {
    RecordingOrigin::with_handler(|_, req, sock| {
        if req.starts_with(b"GET /slow") {
            thread::sleep(Duration::from_secs(7));
        }
        sock.write_all(OK2).is_ok()
    })
}

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").into_bytes()
}

#[test]
fn a_request_in_progress_finishes_and_then_the_process_exits() {
    let origin = origin();
    let (mut gateway, port) = Gateway::start(origin.addr(), &[]);
    let slow = thread::spawn(move || text(&exchange(port, &get("/slow"), Duration::from_secs(12))));
    thread::sleep(Duration::from_millis(300));
    gateway.terminate();
    let answer = slow.join().unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer:?}");
    gateway.exits_within(Duration::from_secs(3));
}

#[test]
fn kept_alive_clients_are_told_and_idle_ones_closed() {
    let origin = origin();
    let (mut gateway, port) = Gateway::start(origin.addr(), &[]);
    let (mut busy, mut idle) = (connect(port), connect(port));
    let mut pending = Vec::new();
    for sock in [&mut busy, &mut idle] {
        sock.write_all(&get("/")).unwrap();
        assert!(read_response(sock, &mut pending).0.contains("Connection: keep-alive"));
    }
    gateway.terminate();
    thread::sleep(Duration::from_millis(500));
    busy.write_all(&get("/")).unwrap();
    let (head, _) = read_response(&mut busy, &mut pending);
    assert!(head.starts_with("HTTP/1.1 200") && head.contains("Connection: close"), "{head}");
    // Kubernetes still sends new connections for a moment.
    let new = text(&exchange(port, &get("/"), Duration::from_secs(2)));
    assert!(new.starts_with("HTTP/1.1 200") && new.contains("Connection: close"), "{new}");
    let closed = closed_silently_within(&mut idle, Duration::from_secs(6));
    assert!(closed > Duration::from_millis(1500), "not before clients had time to move: {closed:?}");
    gateway.exits_within(Duration::from_secs(4));
}

#[test]
fn a_request_that_never_ends_does_not_hold_up_the_exit_for_ever() {
    let origin = origin();
    let (mut gateway, port) = Gateway::start(origin.addr(), &["--drain-timeout", "1"]);
    let slow = thread::spawn(move || exchange(port, &get("/slow"), Duration::from_secs(12)));
    thread::sleep(Duration::from_millis(300));
    gateway.terminate();
    let took = gateway.exits_within(Duration::from_secs(7));
    assert!(took >= Duration::from_secs(4), "3 s and then the timeout: {took:?}");
    assert!(slow.join().unwrap().is_empty());
}

/// HTTP/2 connections count too: they belong to Pingora, not to the event loops.
#[test]
fn an_http2_request_in_progress_finishes() {
    use openssl::ssl::{Ssl, SslConnector, SslMethod, SslVerifyMode};
    let origin = origin();
    let https = free_port();
    let (crt, key) = hyperbyte_gateway::controller::ca::Ca::generate().unwrap().issue_server(&["a".into()]).unwrap();
    let dir = temp_dir("shutdown-h2");
    let (crt_path, key_path) = (dir.join(format!("{https}.crt")), dir.join(format!("{https}.key")));
    std::fs::write(&crt_path, crt).unwrap();
    std::fs::write(&key_path, key).unwrap();
    let (mut gateway, _) = Gateway::start_with_https(
        origin.addr(),
        https,
        &["--tls-cert", crt_path.to_str().unwrap(), "--tls-key", key_path.to_str().unwrap()],
    );
    let status = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        connector.set_alpn_protos(b"\x02h2").unwrap();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", https)).await.unwrap();
        let mut tls = pingora::tls::tokio_ssl::SslStream::new(Ssl::new(connector.build().context()).unwrap(), tcp).unwrap();
        std::pin::Pin::new(&mut tls).connect().await.unwrap();
        let (client, connection) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(connection);
        let mut client = client.ready().await.unwrap();
        let (resp, _) = client.send_request(http::Request::get("https://a/slow").body(()).unwrap(), true).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        gateway.terminate();
        resp.await.expect("answered").status().as_u16()
    });
    assert_eq!(status, 200);
    gateway.exits_within(Duration::from_secs(4));
}

/// A connection refused for want of file descriptors stays queued and raises no new event.
#[test]
fn queued_clients_are_served_once_descriptors_are_free() {
    let origin = origin();
    let (_gateway, port) = Gateway::start_limited(origin.addr(), 90);
    let mut clients: Vec<_> = (0..140).map(|_| connect(port)).collect();
    thread::sleep(Duration::from_millis(1500));
    // The first ones were accepted; the last are waiting in the queue.
    let mut last = clients.pop().unwrap();
    last.write_all(&get("/")).unwrap();
    last.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    assert!(std::io::Read::read(&mut last, &mut [0; 1]).is_err(), "the limit was not reached, so this test shows nothing");
    drop(clients);
    last.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(read_response(&mut last, &mut Vec::new()).0.starts_with("HTTP/1.1 200"));
}

/// Pingora on one port must not take the handoff socket away from the other.
#[test]
fn the_handoff_socket_is_there_for_either_event_loop() {
    let origin = origin();
    for (extra, wanted) in [
        (&["--http-engine", "pingora"][..], true),
        (&["--https-engine", "pingora"][..], true),
        (&["--http-engine", "pingora", "--https-engine", "pingora"][..], false),
    ] {
        let (_gateway, port) = Gateway::start(origin.addr(), extra);
        let sock = temp_dir("shutdown").join(format!("{port}.sock"));
        assert_eq!(std::os::unix::net::UnixStream::connect(&sock).is_ok(), wanted, "{extra:?}");
        let resp = text(&exchange(port, &get("/"), Duration::from_secs(2)));
        assert!(resp.starts_with("HTTP/1.1 200"), "{extra:?}: {resp}");
        if std::net::TcpListener::bind("[::1]:0").is_ok() {
            assert!(std::net::TcpStream::connect(("::1", port)).is_ok(), "{extra:?}: over IPv6");
        }
    }
}
