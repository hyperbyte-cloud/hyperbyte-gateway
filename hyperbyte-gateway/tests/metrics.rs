//! What a scrape says after real traffic, through both engines.

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use hyperbyte_gateway::plan::Plan;
use hyperbyte_gateway::runtime::ServeOptions;
use support::*;

const WAIT: Duration = Duration::from_secs(4);

/// A plan whose only route reports as Ingress `name`.
fn plan(name: &str, origin: std::net::SocketAddr) -> Plan {
    plan_for_ingresses(
        serde_json::json!([{"metadata": {"name": name, "namespace": "shop"}, "spec": {"ingressClassName": "nginx", "rules": [{"host": "a",
            "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}}]),
        origin,
    )
}

/// The value of the sample that has all of `parts`, waiting for it to reach `want`.
fn reaches(parts: &[&str], want: f64) {
    let deadline = Instant::now() + WAIT;
    loop {
        let text = hyperbyte_gateway::metrics::encode(&Plan::empty());
        let line = text.lines().find(|l| !l.starts_with('#') && parts.iter().all(|p| l.contains(p)));
        let got = line.and_then(|l| l.rsplit(' ').next()?.parse::<f64>().ok()).unwrap_or(0.0);
        if got == want {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{parts:?} is {got}, not {want}:\n{}",
            text.lines().filter(|l| l.starts_with("nginx_ingress_controller_requests{")).collect::<Vec<_>>().join("\n")
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn requests(ingress: &str, status: u16, want: f64) {
    let (ingress, status) = (format!("ingress=\"{ingress}\""), format!("status=\"{status}\""));
    reaches(&["nginx_ingress_controller_requests{", &ingress, &status, "service=\"web\""], want);
}

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").into_bytes()
}

/// 200 with 5 bytes, 503 for /503, and no answer but a close for /broken.
fn origin() -> RecordingOrigin {
    RecordingOrigin::with_handler(|_, req, sock| {
        if req.starts_with(b"GET /broken") || req.starts_with(b"POST /broken") {
            return false;
        }
        let status = if req.starts_with(b"GET /503") { "503 Service Unavailable" } else { "200 OK" };
        sock.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 5\r\n\r\nhello").as_bytes()).is_ok()
    })
}

fn check_engine(name: &str, port: u16) {
    for path in ["/", "/", "/503", "/broken"] {
        exchange(port, &get(path), WAIT);
    }
    exchange(port, b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc", WAIT);
    requests(name, 200, 3.0);
    requests(name, 503, 1.0);
    requests(name, 502, 1.0);
    let ingress = format!("ingress=\"{name}\"");
    reaches(&["request_duration_seconds_count{", &ingress], 5.0);
    reaches(&["header_duration_seconds_count{", &ingress], 4.0);
    reaches(&["request_body_bytes_total{", &ingress], 3.0);
}

#[test]
fn the_fast_engine_reports_the_status_the_client_saw() {
    let origin = origin();
    check_engine("fast", start_fast(plan("fast", origin.addr())));
    reaches(&["response_body_bytes_total{", "ingress=\"fast\""], 20.0);
}

#[test]
fn pingora_reports_the_same() {
    let origin = origin();
    check_engine("pingora", start_pingora(plan("pingora", origin.addr())));
}

#[test]
fn a_request_handed_to_pingora_is_counted_once() {
    let dir = temp_dir("metrics-handoff");
    let origin = TlsOrigin::start(&dir);
    let sock = dir.join("h1.sock");
    let make = || {
        let mut plan = plan("handed", origin.addr);
        for handle in plan.backends.values_mut() {
            use hyperbyte_gateway::plan::{BackendHandle, BackendSet, LbPolicy, Protocol};
            *handle = BackendHandle::new(BackendSet::new("shop/web/80", vec![origin.addr], LbPolicy::RoundRobin, Protocol::Https));
        }
        plan
    };
    start_pingora_uds(make(), &sock);
    let port = start_fast_with(make(), ServeOptions { handoff: Some(sock), ..Default::default() });
    for _ in 0..3 {
        assert!(text(&exchange(port, &get("/"), WAIT)).starts_with("HTTP/1.1 200"));
    }
    requests("handed", 200, 3.0);
    thread::sleep(Duration::from_millis(200));
    requests("handed", 200, 3.0);
    requests("handed", 499, 0.0);
}

#[test]
fn a_client_that_leaves_is_a_499() {
    let origin = RecordingOrigin::with_handler(|_, _, sock| {
        thread::sleep(Duration::from_millis(600));
        sock.write_all(OK2).is_ok()
    });
    let port = start_fast(plan("left", origin.addr()));
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.write_all(&get("/")).unwrap();
    thread::sleep(Duration::from_millis(100));
    drop(sock);
    requests("left", 499, 1.0);
    requests("left", 200, 0.0);
}

#[test]
fn refusals_count_for_their_route_and_strays_for_none() {
    let origin = origin();
    let list = serde_json::json!([{"metadata": {"name": "refuses", "namespace": "shop", "annotations": {
            "nginx.ingress.kubernetes.io/whitelist-source-range": "10.0.0.0/8"}},
        "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [{"path": "/", "pathType": "Prefix",
            "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}}]);
    let port = start_fast(plan_for_ingresses(list, origin.addr()));
    exchange(port, &get("/"), WAIT);
    requests("refuses", 403, 1.0);
    exchange(port, b"GET / HTTP/1.1\r\nHost: unknown\r\nConnection: close\r\n\r\n", WAIT);
    exchange(port, b"NONSENSE\r\n\r\n", WAIT);
    reaches(&["requests{ingress=\"-\"", "status=\"404\""], 1.0);
    reaches(&["requests{ingress=\"-\"", "status=\"400\""], 1.0);
}

#[test]
fn the_metrics_endpoint_serves_them() {
    let origin = origin();
    let shared = hyperbyte_gateway::share(plan("endpoint", origin.addr()));
    let port = free_port();
    let health =
        hyperbyte_gateway::health::Health { port, ready: Arc::new(std::sync::atomic::AtomicBool::new(true)), plan: Arc::clone(&shared) };
    thread::spawn(move || {
        use pingora::services::background::BackgroundService;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (_stop, shutdown) = tokio::sync::watch::channel(false);
        runtime.block_on(health.start(shutdown));
    });
    let deadline = Instant::now() + WAIT;
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(sock) => break sock,
            Err(_) => assert!(Instant::now() < deadline),
        }
        thread::sleep(Duration::from_millis(10));
    };
    sock.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut body = String::new();
    sock.read_to_string(&mut body).unwrap();
    assert!(body.starts_with("HTTP/1.1 200") && body.contains("text/plain; version=0.0.4"), "{body}");
    assert!(body.contains(r#"hyperbyte_gateway_backend_endpoints{backend="shop/web/80",state="healthy"} 1"#), "{body}");
}
