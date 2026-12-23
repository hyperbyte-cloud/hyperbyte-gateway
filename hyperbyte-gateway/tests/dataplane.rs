use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    support::free_port()
}

fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = format!("from-{port}\n{req}");
            let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    port
}

fn http(port: u16, host: &str, path: &str) -> String {
    let mut sock = TcpStreamWait::connect(port);
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).unwrap();
    out
}

struct TcpStreamWait(std::net::TcpStream);
impl TcpStreamWait {
    fn connect(port: u16) -> std::net::TcpStream {
        let addr = format!("127.0.0.1:{port}");
        for _ in 0..50 {
            if let Ok(stream) = std::net::TcpStream::connect(&addr) {
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                return stream;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("connect {addr}");
    }
}
impl std::ops::Deref for TcpStreamWait {
    type Target = std::net::TcpStream;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for TcpStreamWait {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[test]
fn proxies_round_robin_and_forwards_client_headers() {
    let a = origin();
    let b = origin();
    let http_port = free_port();
    let https_port = free_port();
    let health = free_port();
    let bin = env!("CARGO_BIN_EXE_hyperbyte-gateway");
    let child = Command::new(bin)
        .args([
            "--static-mode",
            "--http-port",
            &http_port.to_string(),
            "--https-port",
            &https_port.to_string(),
            "--healthz-port",
            &health.to_string(),
            "--threads",
            "2",
            "--host",
            "example.com",
            "--path",
            "/",
            "--upstream",
            &format!("127.0.0.1:{a},127.0.0.1:{b}"),
        ])
        .arg("--handoff-socket")
        .arg(support::temp_dir("handoff").join(format!("h1-{http_port}.sock")))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let _guard = Guard(child);
    let health_body = http(health, "localhost", "/healthz");
    assert!(health_body.contains("200"), "{health_body}");
    assert!(health_body.contains("ok"));
    let mut saw_a = false;
    let mut saw_b = false;
    for _ in 0..8 {
        let body = http(http_port, "example.com", "/shop");
        assert!(body.contains("X-Real-IP") || body.contains("x-real-ip"), "{body}");
        assert!(body.contains("example.com"), "{body}");
        if body.contains(&format!("from-{a}")) {
            saw_a = true;
        }
        if body.contains(&format!("from-{b}")) {
            saw_b = true;
        }
    }
    assert!(saw_a && saw_b, "expected both origins, a={saw_a} b={saw_b}");
    let missing = http(http_port, "other.example", "/");
    assert!(missing.contains("404"), "{missing}");
}

mod support;

fn admin_and_public(origin: std::net::SocketAddr) -> hyperbyte_gateway::plan::Plan {
    let path =
        |p: &str| serde_json::json!({"path": p, "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    support::plan_for_ingresses(
        serde_json::json!([
            {
                "metadata": {"name": "admin", "namespace": "shop",
                    "annotations": {"nginx.ingress.kubernetes.io/whitelist-source-range": "10.0.0.0/8"}},
                "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [path("/admin")]}}]}
            },
            {
                "metadata": {"name": "public", "namespace": "shop"},
                "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [path("/public")]}}]}
            }
        ]),
        origin,
    )
}

fn status_line(port: u16, path: &str) -> String {
    let raw = format!("GET {path} HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n");
    let resp = support::text(&support::exchange(port, raw.as_bytes(), Duration::from_secs(2)));
    resp.lines().next().unwrap_or("").to_string()
}

#[test]
fn dot_segments_cannot_skip_a_protected_path() {
    let origin = support::RecordingOrigin::start(vec![support::OK2.to_vec()]);
    let fast = support::start_fast(admin_and_public(origin.addr()));
    let pingora = support::start_pingora(admin_and_public(origin.addr()));
    for (engine, port) in [("fast", fast), ("pingora", pingora)] {
        let control = status_line(port, "/public/x");
        assert!(control.contains(" 200"), "{engine}: control request -> {control}");
        assert!(status_line(port, "/admin").contains(" 403"), "{engine}: direct");
        for sneaky in ["/public/../admin", "/public/..%2Fadmin", "//admin", "/%61dmin"] {
            let line = status_line(port, sneaky);
            assert!(line.contains(" 403"), "{engine}: {sneaky} -> {line}");
        }
        assert!(status_line(port, "/..").contains(" 400"), "{engine}: above root");
    }
}

/// nginx ends the path at `#`. Matching `/admin#/../public` as `/public` while sending it on
/// as it is lets a backend that drops the fragment serve `/admin`.
#[test]
fn a_fragment_cannot_skip_a_protected_path() {
    let origin = support::RecordingOrigin::start(vec![support::OK2.to_vec()]);
    let fast = support::start_fast(admin_and_public(origin.addr()));
    let pingora = support::start_pingora(admin_and_public(origin.addr()));
    for (engine, port) in [("fast", fast), ("pingora", pingora)] {
        for sneaky in
            ["/admin#/../public", "/admin/x#/../../public", "/admin#", "/admin?a#/../public", "http://app.example/admin#/../public"]
        {
            let line = status_line(port, sneaky);
            assert!(line.contains(" 403"), "{engine}: {sneaky} -> {line}");
        }
        let before = origin.received_text().len();
        assert!(status_line(port, "/public/a?b=1#c/../d").contains(" 200"), "{engine}");
        let seen = origin.received_text()[before..].to_string();
        assert!(seen.starts_with("GET /public/a?b=1 HTTP/1.1\r\n"), "{engine}: {seen}");
        let before = origin.received_text().len();
        assert!(status_line(port, "/public/a%23b").contains(" 200"), "{engine}");
        assert!(
            origin.received_text()[before..].starts_with("GET /public/a%23b HTTP/1.1\r\n"),
            "{engine}: an encoded # is part of the path"
        );
    }
}

#[test]
fn binary_listens_on_the_handoff_socket() {
    use std::os::unix::fs::PermissionsExt;
    let dir = support::temp_dir("bin-handoff");
    let sock = dir.join("h1.sock");
    let _ = std::fs::remove_file(&sock);
    let origin = support::RecordingOrigin::start(vec![support::OK2.to_vec()]);
    let (http_port, https_port, health) = (free_port(), free_port(), free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
        .args(["--static-mode", "--threads", "1", "--host", "a"])
        .args(["--http-port", &http_port.to_string(), "--https-port", &https_port.to_string()])
        .args(["--healthz-port", &health.to_string(), "--upstream", &origin.addr().to_string()])
        .arg("--handoff-socket")
        .arg(&sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = Guard(child);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(&sock).is_err() {
        assert!(std::time::Instant::now() < deadline, "no listener on {}", sock.display());
        thread::sleep(Duration::from_millis(50));
    }
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode {mode:o}");
}

#[test]
fn binary_accepts_gateway_flag() {
    let (http_port, https_port, health) = (free_port(), free_port(), free_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
        .arg("--handoff-socket")
        .arg(support::temp_dir("handoff").join(format!("h1-{}.sock", support::free_port())))
        .args(["--static-mode", "--gateway=shop/web", "--gateway-mode=provisioned", "--threads", "1"])
        .args(["--http-port", &http_port.to_string(), "--https-port", &https_port.to_string(), "--healthz-port", &health.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_secs(1));
    assert!(child.try_wait().unwrap().is_none(), "the binary rejected --gateway");
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn sigterm_drains_and_exits_promptly() {
    // Like Istio's gateways: drain briefly, then exit, well inside the pod's grace period.
    let (http_port, https_port, health) = (free_port(), free_port(), free_port());
    let dir = support::temp_dir("sigterm");
    let log = dir.join(format!("log-{http_port}"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
        .arg("--handoff-socket")
        .arg(support::temp_dir("handoff").join(format!("h1-{}.sock", support::free_port())))
        .args(["--static-mode", "--threads", "1"])
        .args(["--http-port", &http_port.to_string(), "--https-port", &https_port.to_string(), "--healthz-port", &health.to_string()])
        .stdout(Stdio::null())
        .env("RUST_LOG", "debug")
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_secs(2));
    let start = std::time::Instant::now();
    Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            let tail: Vec<&str> = text.lines().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect();
            panic!("still running 20 s after SIGTERM; log tail:\n{}", tail.join("\n"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(start.elapsed() < Duration::from_secs(8), "took {:?}", start.elapsed());
}

#[test]
fn test_ports_stay_below_the_ephemeral_range() {
    // Ports at or above 32768 can be handed out by the kernel to a `bind(:0)` origin
    // between the probe and the real bind, so a test would talk to the wrong server.
    const { assert!(support::PORTS.start >= 1024 && support::PORTS.end <= 32768) };
    for _ in 0..100 {
        assert!(support::PORTS.contains(&support::free_port()));
    }
}

struct OneDataPlane;

#[async_trait::async_trait]
impl hyperbyte_gateway::controller::push::Authenticator for OneDataPlane {
    async fn service_account(&self, token: &str) -> Option<(String, String)> {
        (token == "dp-token").then(|| ("gw".to_string(), "web-hyperbyte".to_string()))
    }
}

#[test]
fn data_plane_serves_what_the_controller_pushes_without_api_access() {
    use hyperbyte_gateway::controller::{ca::Ca, push, snapshot::Snapshot};
    let origin = support::RecordingOrigin::start(vec![support::OK2.to_vec()]);
    let (http_port, https_port, health, config_port) = (free_port(), free_port(), free_port(), free_port());
    let snapshot: Snapshot = serde_json::from_value(serde_json::json!({
        "gatewayClasses": [{"metadata": {"name": "hyperbyte"}, "spec": {"controllerName": "hyperbyte.cloud/ingress"}}],
        "gateways": [{"metadata": {"name": "web", "namespace": "gw"}, "spec": {"gatewayClassName": "hyperbyte",
            "listeners": [{"name": "http", "port": http_port, "protocol": "HTTP"}]}}],
        "httpRoutes": [{"metadata": {"name": "app", "namespace": "gw"}, "spec": {"parentRefs": [{"name": "web"}],
            "hostnames": ["pushed.example.com"], "rules": [{"backendRefs": [{"name": "app", "port": 80}]}]}}],
        "services": [{"metadata": {"name": "app", "namespace": "gw"}, "spec": {"ports": [{"port": 80, "targetPort": origin.addr().port()}]}}],
        "slices": [{"metadata": {"name": "app-1", "namespace": "gw", "labels": {"kubernetes.io/service-name": "app"}},
            "addressType": "IPv4", "endpoints": [{"addresses": ["127.0.0.1"], "conditions": {"ready": true}}],
            "ports": [{"port": origin.addr().port()}]}]
    }))
    .unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let ca = Ca::generate().unwrap();
    let ca_pem = ca.cert_pem().unwrap();
    let store = push::Store::default();
    store.publish(std::collections::HashMap::from([("gw/web-hyperbyte".to_string(), snapshot)]));
    let listener = rt.block_on(tokio::net::TcpListener::bind(("127.0.0.1", config_port))).unwrap();
    rt.spawn(push::serve(
        listener,
        move || ca.issue_server(&["localhost".into()]),
        store,
        std::sync::Arc::new(OneDataPlane),
        Default::default(),
    ));

    let dir = support::temp_dir("dp-push");
    let token = dir.join(format!("token-{config_port}"));
    std::fs::write(&token, "dp-token").unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
        .args(["--gateway=gw/web", "--threads", "1"])
        .arg(format!("--controller=localhost:{config_port}"))
        .arg("--controller-token")
        .arg(&token)
        .arg("--handoff-socket")
        .arg(dir.join(format!("h1-{config_port}.sock")))
        .args(["--http-port", &http_port.to_string(), "--https-port", &https_port.to_string(), "--healthz-port", &health.to_string()])
        // No KUBECONFIG and no in-cluster token: any API call would fail.
        .env_remove("KUBECONFIG")
        .env("KUBERNETES_SERVICE_HOST", "")
        .env(push::CA_ENV, String::from_utf8(ca_pem).unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = Guard(child);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let resp = std::net::TcpStream::connect(("127.0.0.1", http_port)).ok().map(|_| http(http_port, "pushed.example.com", "/"));
        if resp.as_deref().is_some_and(|r| r.starts_with("HTTP/1.1 200")) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the data plane never served the pushed route: {resp:?}");
        thread::sleep(Duration::from_millis(100));
    }
    assert!(origin.received_text().to_ascii_lowercase().contains("host: pushed.example.com"), "the request reached the pushed backend");
    assert!(http(health, "localhost", "/readyz").starts_with("HTTP/1.1 200"), "ready once configured");
}

#[test]
fn data_plane_is_alive_but_not_ready_until_it_has_config() {
    use hyperbyte_gateway::controller::{ca::Ca, push};
    let (http_port, https_port, health, nobody) = (free_port(), free_port(), free_port(), free_port());
    let dir = support::temp_dir("dp-unready");
    let token = dir.join(format!("token-{nobody}"));
    std::fs::write(&token, "t").unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway"))
        .args(["--gateway=gw/web", "--threads", "1"])
        .arg(format!("--controller=localhost:{nobody}"))
        .arg("--controller-token")
        .arg(&token)
        .arg("--handoff-socket")
        .arg(dir.join(format!("h1-{nobody}.sock")))
        .args(["--http-port", &http_port.to_string(), "--https-port", &https_port.to_string(), "--healthz-port", &health.to_string()])
        .env(push::CA_ENV, String::from_utf8(Ca::generate().unwrap().cert_pem().unwrap()).unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = Guard(child);
    assert!(http(health, "localhost", "/healthz").starts_with("HTTP/1.1 200"), "alive: no restart loop while the controller is away");
    thread::sleep(Duration::from_millis(500));
    let ready = http(health, "localhost", "/readyz");
    assert!(ready.starts_with("HTTP/1.1 503"), "no config yet, so no traffic: {ready}");
}
