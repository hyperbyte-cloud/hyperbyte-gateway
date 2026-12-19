//! Process-wide memory settings.
//!
//! With transparent huge pages set to `always` (common on hosts and the default on
//! several distributions), every touched 2 MiB region of anonymous memory becomes a
//! resident huge page: each thread stack and allocator extent costs 2 MiB however
//! little of it is used. The gateway runs several threads per core, so on a 48-core
//! node that was about 1 GiB of resident memory while idle. It opts out at startup.

mod support;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Gateway(Child);

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_static_gateway() -> Gateway {
    let dir = std::env::temp_dir().join(format!("hbg-thp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=example.com"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl");
    assert!(status.success());
    let http = support::free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
        .args(["--static-mode", "--threads", "2", "--host", "example.com", "--path", "/", "--upstream", "127.0.0.1:9"])
        .args(["--http-port", &http.to_string()])
        .args(["--https-port", &support::free_port().to_string()])
        .args(["--healthz-port", &support::free_port().to_string()])
        .args(["--handoff-socket", dir.join("h1.sock").to_str().unwrap()])
        .arg("--tls-cert")
        .arg(&cert)
        .arg("--tls-key")
        .arg(&key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hyperbyte-gateway");
    let gateway = Gateway(child);
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", http)).is_err() {
        assert!(Instant::now() < deadline, "gateway did not listen");
        std::thread::sleep(Duration::from_millis(50));
    }
    gateway
}

#[test]
fn transparent_huge_pages_are_off_for_the_process() {
    let gateway = start_static_gateway();
    let status = std::fs::read_to_string(format!("/proc/{}/status", gateway.0.id())).unwrap();
    let Some(line) = status.lines().find(|l| l.starts_with("THP_enabled:")) else {
        eprintln!("skipped: this kernel does not report THP_enabled");
        return;
    };
    assert_eq!(line.split_whitespace().nth(1), Some("0"), "{line}");
}
