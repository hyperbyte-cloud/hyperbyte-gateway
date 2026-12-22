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
        let (http, https, health) = (free_port(), free_port(), free_port());
        let child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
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
