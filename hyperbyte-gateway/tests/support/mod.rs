//! Helpers that drive the port-80 engine in-process against a scripted origin.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hyperbyte_gateway::plan::Plan;

pub mod stack;

/// Where [`free_port`] looks.
pub const PORTS: std::ops::Range<u16> = 20_000..32_700;

/// A port for a test server. Handed out from a per-process counter below the kernel's
/// ephemeral range (32768+), so two servers in one test binary never get the same port
/// and client sockets never occupy it. Engines bind with SO_REUSEPORT, which would
/// otherwise let two of them share a port silently.
pub fn free_port() -> u16 {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    // Below the kernel's ephemeral range (32768+), which `bind(:0)` origins
    // draw from; the start is spread by pid so concurrent test binaries rarely overlap.
    let offset = (std::process::id() as usize % 53) * 240;
    loop {
        let port = PORTS.start + ((offset + NEXT.fetch_add(1, Ordering::SeqCst)) % PORTS.len()) as u16;
        if port_probe(port).is_some() && reserve(port) {
            return port;
        }
    }
}

/// Keep `port` from other test processes until this one exits. The gateway's listeners share
/// ports (SO_REUSEPORT), so two processes on one port would answer each other's clients.
fn reserve(port: u16) -> bool {
    static HELD: Mutex<std::collections::BTreeMap<u16, std::fs::File>> = Mutex::new(std::collections::BTreeMap::new());
    let mut held = HELD.lock().unwrap();
    if held.contains_key(&port) {
        return true;
    }
    // Ports belong to the machine, whatever TMPDIR says.
    let dir = std::path::Path::new("/tmp/hyperbyte-gateway-test-ports");
    std::fs::create_dir_all(dir).unwrap();
    let file = std::fs::File::create(dir.join(port.to_string())).unwrap();
    if file.try_lock().is_err() {
        return false;
    }
    held.insert(port, file);
    true
}

/// Claims `port` briefly to check it is free: bound with SO_REUSEADDR and never
/// listening. A process spawned by another test thread at that instant inherits a copy
/// until it execs; a listening copy would take the server's connections and block its
/// bind, while a bound-only copy does neither (see tests/port_probe.rs).
pub fn port_probe(port: u16) -> Option<socket2::Socket> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).ok()?;
    socket.set_reuse_address(true).ok()?;
    socket.bind(&SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)).into()).ok()?;
    Some(socket)
}

/// An origin that records every byte it receives and answers the i-th request
/// head it sees (across all connections) with `script[i]`, repeating the last entry.
pub struct RecordingOrigin {
    port: u16,
    received: Arc<Mutex<Vec<u8>>>,
    connections: Arc<AtomicUsize>,
}

impl RecordingOrigin {
    pub fn start(script: Vec<Vec<u8>>) -> Self {
        assert!(!script.is_empty(), "script needs at least one response");
        Self::with_handler(move |i, _req, sock| sock.write_all(&script[i.min(script.len() - 1)]).is_ok())
    }

    /// `handler(i, request, socket)` answers the i-th complete request (across all
    /// connections). Returning false closes that connection.
    pub fn with_handler<F>(handler: F) -> Self
    where
        F: Fn(usize, &[u8], &mut TcpStream) -> bool + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        {
            let received = Arc::clone(&received);
            let connections = Arc::clone(&connections);
            thread::spawn(move || {
                for sock in listener.incoming().flatten() {
                    connections.fetch_add(1, Ordering::SeqCst);
                    let received = Arc::clone(&received);
                    let served = Arc::clone(&served);
                    let handler = Arc::clone(&handler);
                    thread::spawn(move || serve_origin(sock, &received, &served, &*handler));
                }
            });
        }
        Self { port, received, connections }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn addr(&self) -> SocketAddr {
        format!("127.0.0.1:{}", self.port).parse().unwrap()
    }

    pub fn received(&self) -> Vec<u8> {
        self.received.lock().unwrap().clone()
    }

    pub fn received_text(&self) -> String {
        String::from_utf8_lossy(&self.received()).into_owned()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn serve_origin(
    mut sock: TcpStream,
    received: &Mutex<Vec<u8>>,
    served: &AtomicUsize,
    handler: &(dyn Fn(usize, &[u8], &mut TcpStream) -> bool + Send + Sync),
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        // Answer every complete request already buffered.
        while let Some(consumed) = complete_request(&buf) {
            let request: Vec<u8> = buf.drain(..consumed).collect();
            let i = served.fetch_add(1, Ordering::SeqCst);
            if !handler(i, &request, &mut sock) {
                return;
            }
        }
        let n = match sock.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        received.lock().unwrap().extend_from_slice(&tmp[..n]);
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Length of the first complete request (head plus body) in `buf`.
fn complete_request(buf: &[u8]) -> Option<usize> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(head) = req.parse(buf).ok()? else {
        return None;
    };
    let mut length = 0usize;
    let mut chunked = false;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            length = std::str::from_utf8(h.value).ok()?.trim().parse().ok()?;
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = true;
        }
    }
    if chunked {
        let end = buf[head..].windows(5).position(|w| w == b"0\r\n\r\n")?;
        return Some(head + end + 5);
    }
    (buf.len() >= head + length).then_some(head + length)
}

/// Start the port-80 engine on a free port with one worker and wait until it accepts.
pub fn start_fast(plan: Plan) -> u16 {
    let port = free_port();
    hyperbyte_gateway::runtime::serve_http(hyperbyte_gateway::share(plan), port, 1).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "engine did not listen on {port}");
        thread::sleep(Duration::from_millis(10));
    }
    port
}

/// Write `raw`, then read until EOF or until nothing arrives for `wait`.
pub fn exchange(port: u16, raw: &[u8], wait: Duration) -> Vec<u8> {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(wait)).unwrap();
    sock.write_all(raw).unwrap();
    read_until_quiet(&mut sock)
}

pub fn read_until_quiet(sock: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match sock.read(&mut tmp) {
            Ok(0) => return out,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(_) => return out,
        }
    }
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

pub const OK2: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

/// Start the Pingora engine (the code that serves TLS and HTTP/2) on a free cleartext port.
pub fn start_pingora(plan: Plan) -> u16 {
    use pingora::server::Server;
    let port = free_port();
    let mut server = Server::new(None).unwrap();
    server.bootstrap();
    let proxy = hyperbyte_gateway::runtime::IngressProxy { plan: hyperbyte_gateway::share(plan), access: None };
    let mut svc = pingora::proxy::http_proxy_service(&server.configuration, proxy);
    svc.add_tcp(&format!("127.0.0.1:{port}"));
    server.add_service(svc);
    thread::spawn(move || server.run_forever());
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "pingora did not listen on {port}");
        thread::sleep(Duration::from_millis(20));
    }
    port
}

/// Compile Ingress objects whose backends are Service `web` (port 80) in namespace `shop`,
/// pointed at `origin`.
pub fn plan_for_ingresses(ingresses: serde_json::Value, origin: SocketAddr) -> Plan {
    plan_for(ingresses, origin, serde_json::json!({}))
}

/// The same, with ingress-nginx's global settings.
pub fn plan_for(ingresses: serde_json::Value, origin: SocketAddr, config: serde_json::Value) -> Plan {
    plan_with(ingresses, origin, config, serde_json::json!([]))
}

/// And with Secrets.
pub fn plan_with(ingresses: serde_json::Value, origin: SocketAddr, config: serde_json::Value, secrets: serde_json::Value) -> Plan {
    let secrets: Vec<k8s_openapi::api::core::v1::Secret> = serde_json::from_value(secrets).unwrap();
    use hyperbyte_gateway::controller::{compile, ClusterView, WatchConfig};
    let ingresses: Vec<k8s_openapi::api::networking::v1::Ingress> = serde_json::from_value(ingresses).unwrap();
    let service: k8s_openapi::api::core::v1::Service = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"ports": [{"name": "http", "port": 80, "targetPort": origin.port()}]}
    }))
    .unwrap();
    let slice: k8s_openapi::api::discovery::v1::EndpointSlice = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "web", "namespace": "shop", "labels": {"kubernetes.io/service-name": "web"}},
        "addressType": "IPv4",
        "endpoints": [{"addresses": [origin.ip().to_string()], "conditions": {"ready": true}}],
        "ports": [{"name": "http", "port": origin.port()}]
    }))
    .unwrap();
    compile(
        &WatchConfig::default(),
        &ClusterView {
            ingresses: &ingresses,
            services: &[service],
            slices: &[slice],
            secrets: &secrets,
            config: Some(&serde_json::from_value(serde_json::json!({ "data": config })).unwrap()),
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        },
    )
    .plan
}

/// Read one HTTP/1.1 response with a Content-Length or chunked body from `sock`.
/// Returns (head, body). Leaves anything after it in `pending`.
pub fn read_response(sock: &mut TcpStream, pending: &mut Vec<u8>) -> (String, Vec<u8>) {
    let mut tmp = [0u8; 8192];
    loop {
        if let Some(pos) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&pending[..pos + 4]).into_owned();
            let lower = head.to_ascii_lowercase();
            let rest_start = pos + 4;
            if lower.contains("transfer-encoding: chunked") {
                if let Some(end) = pending[rest_start..].windows(5).position(|w| w == b"0\r\n\r\n") {
                    let raw: Vec<u8> = pending[rest_start..rest_start + end + 5].to_vec();
                    pending.drain(..rest_start + end + 5);
                    return (head, dechunk(&raw));
                }
            } else {
                let len =
                    lower.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                let len = if head.starts_with("HTTP/1.1 1") || head.contains(" 204 ") || head.contains(" 304 ") { 0 } else { len };
                if pending.len() >= rest_start + len {
                    let body = pending[rest_start..rest_start + len].to_vec();
                    pending.drain(..rest_start + len);
                    return (head, body);
                }
            }
        }
        let n = sock.read(&mut tmp).expect("read response");
        assert!(n > 0, "connection closed mid-response: {}", text(pending));
        pending.extend_from_slice(&tmp[..n]);
    }
}

pub fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let line_end = raw.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&raw[..line_end]).unwrap().split(';').next().unwrap(), 16).unwrap();
        raw = &raw[line_end + 2..];
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

pub fn connect(port: u16) -> TcpStream {
    let sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock
}

pub fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:").map(|v| v.trim().trim_end_matches(" kB").trim().parse().unwrap()))
        .unwrap()
}

/// Start the port-80 engine with explicit options.
pub fn start_fast_with(plan: Plan, opts: hyperbyte_gateway::runtime::ServeOptions) -> u16 {
    let port = free_port();
    hyperbyte_gateway::runtime::serve_http_with(hyperbyte_gateway::share(plan), port, 1, opts).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "engine did not listen on {port}");
        thread::sleep(Duration::from_millis(10));
    }
    port
}

/// Seconds until the peer closes `sock`, failing if any byte arrives first.
pub fn closed_silently_within(sock: &mut TcpStream, limit: Duration) -> Duration {
    let start = Instant::now();
    sock.set_read_timeout(Some(limit)).unwrap();
    let mut tmp = [0u8; 64];
    match sock.read(&mut tmp) {
        Ok(0) => start.elapsed(),
        Ok(n) => panic!("expected a silent close, got {:?}", text(&tmp[..n])),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => start.elapsed(),
        Err(e) => panic!("not closed within {limit:?}: {e}"),
    }
}

/// Start the Pingora engine on a Unix socket, as `main` does for the handoff.
pub fn start_pingora_uds(plan: Plan, path: &std::path::Path) {
    use pingora::server::Server;
    let _ = env_logger::builder().is_test(true).try_init();
    let _ = std::fs::remove_file(path);
    let mut server = Server::new(None).unwrap();
    server.bootstrap();
    let proxy = hyperbyte_gateway::runtime::IngressProxy { plan: hyperbyte_gateway::share(plan), access: None };
    let mut svc = pingora::proxy::http_proxy_service(&server.configuration, proxy);
    svc.add_uds(path.to_str().unwrap(), None);
    server.add_service(svc);
    thread::spawn(move || server.run_forever());
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(path).is_err() {
        assert!(Instant::now() < deadline, "pingora did not listen on {}", path.display());
        thread::sleep(Duration::from_millis(20));
    }
}

/// An HTTPS origin with a self-signed certificate. Records decrypted request bytes and
/// answers every request with `OK2`.
pub struct TlsOrigin {
    pub addr: SocketAddr,
    received: Arc<Mutex<Vec<u8>>>,
}

impl TlsOrigin {
    pub fn start(dir: &std::path::Path) -> Self {
        use pingora::tls::ssl::{SslAcceptor, SslFiletype, SslMethod};
        let cert = dir.join("origin.crt");
        let key = dir.join("origin.key");
        let status = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=origin.local"])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("openssl");
        assert!(status.success());
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder.set_private_key_file(&key, SslFiletype::PEM).unwrap();
        builder.set_certificate_chain_file(&cert).unwrap();
        let acceptor = Arc::new(builder.build());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&received);
        thread::spawn(move || {
            for sock in listener.incoming().flatten() {
                let acceptor = Arc::clone(&acceptor);
                let rec = Arc::clone(&rec);
                thread::spawn(move || {
                    let Ok(mut tls) = acceptor.accept(sock) else { return };
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        while let Some(n) = complete_request(&buf) {
                            buf.drain(..n);
                            if tls.write_all(OK2).is_err() {
                                return;
                            }
                        }
                        match tls.read(&mut tmp) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                rec.lock().unwrap().extend_from_slice(&tmp[..n]);
                                buf.extend_from_slice(&tmp[..n]);
                            }
                        }
                    }
                });
            }
        });
        Self { addr, received }
    }

    pub fn received_text(&self) -> String {
        String::from_utf8_lossy(&self.received.lock().unwrap()).into_owned()
    }
}

/// A one-route plan whose backend speaks HTTPS.
pub fn https_plan(host: &str, origin: SocketAddr) -> Plan {
    use hyperbyte_gateway::plan::{BackendHandle, BackendSet, LbPolicy, Protocol};
    let mut plan = hyperbyte_gateway::static_plan(host, "/", vec![origin], 443);
    let set = BackendSet::new("static/upstream".to_string(), vec![origin], LbPolicy::RoundRobin, Protocol::Https);
    plan.backends.insert("static/upstream".into(), BackendHandle::new(set));
    plan
}

pub fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hb-test-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
