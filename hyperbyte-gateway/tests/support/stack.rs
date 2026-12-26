//! The gateway as it runs by default, in this process: the HTTP/1 engine on both ports,
//! HTTP/2 and the handoff on Pingora. And a client for it that is hard to please: what
//! times out, resets or ends early is not an answer.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use hyperbyte_gateway::plan::{CertifiedKey, Plan};
use hyperbyte_gateway::runtime::ServeOptions;

use super::{connect, free_port, temp_dir};

/// How a client reaches the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Http,
    /// HTTP/1.1 over TLS.
    Https,
    /// HTTP/2 over TLS, as browsers do.
    H2,
}

pub const EVERY_WAY: [Via; 3] = [Via::Http, Via::Https, Via::H2];

pub struct Stack {
    pub http: u16,
    pub https: u16,
}

/// A certificate for tests that do not care which.
fn any_certificate() -> Arc<CertifiedKey> {
    static CERT: OnceLock<Arc<CertifiedKey>> = OnceLock::new();
    Arc::clone(CERT.get_or_init(|| {
        let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
        let (crt, key) = ca.issue_server(&["a".into()]).unwrap();
        Arc::new(CertifiedKey::from_pem(&crt, &key).unwrap())
    }))
}

impl Stack {
    pub fn start(mut plan: Plan) -> Self {
        use pingora::services::background::background_service;
        plan.default_cert.get_or_insert_with(any_certificate);
        let plan = hyperbyte_gateway::share(plan);
        let (http, https) = (free_port(), free_port());
        let socket = temp_dir("stack").join(format!("{http}.sock"));
        let _ = std::fs::remove_file(&socket);

        let mut server = pingora::server::Server::new(None).unwrap();
        server.bootstrap();
        let proxy = hyperbyte_gateway::runtime::IngressProxy { plan: Arc::clone(&plan), access: None };
        let mut handed_over = pingora::proxy::http_proxy_service(&server.configuration, proxy);
        handed_over.add_uds(socket.to_str().unwrap(), None);
        server.add_service(handed_over);
        let (h2, service) =
            hyperbyte_gateway::runtime::h2_handoff::h2_handoff(Arc::clone(&plan), None, &server.configuration, Default::default()).unwrap();
        let mut service = background_service(hyperbyte_gateway::runtime::h2_handoff::SERVICE_NAME, service);
        service.threads = Some(1);
        server.add_service(service);
        thread::spawn(move || server.run_forever());

        let tls = hyperbyte_gateway::runtime::tls_acceptor(Arc::clone(&plan)).unwrap();
        let options = |tls, h2| ServeOptions { tls, h2, handoff: Some(socket.clone()), ..ServeOptions::default() };
        hyperbyte_gateway::runtime::serve_http_with(Arc::clone(&plan), http, 1, options(None, None)).unwrap();
        hyperbyte_gateway::runtime::serve_http_with(plan, https, 1, options(Some(tls), Some(h2))).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::os::unix::net::UnixStream::connect(&socket).is_err()
            || [http, https].iter().any(|port| TcpStream::connect(("127.0.0.1", *port)).is_err())
        {
            assert!(Instant::now() < deadline, "the gateway did not start");
            thread::sleep(Duration::from_millis(10));
        }
        Self { http, https }
    }

    pub fn ask(&self, via: Via, request: Ask) -> Answer {
        match via {
            Via::Http => over_http1(connect(self.http), request),
            Via::Https => {
                let tls = tls_connect_as(self.https, &request.sni, b"\x08http/1.1", request.identity.as_ref());
                over_http1(tls, request)
            }
            Via::H2 => over_http2(self.https, request),
        }
    }

    pub fn get(&self, via: Via, path: &str) -> Answer {
        self.ask(via, Ask::new("GET", path))
    }
}

pub type Identity = (Vec<openssl::x509::X509>, openssl::pkey::PKey<openssl::pkey::Private>);

pub struct Ask {
    method: String,
    path: String,
    host: String,
    headers: Vec<(String, String)>,
    /// Each piece is sent after its pause.
    body: Vec<(Duration, Vec<u8>)>,
    /// What the TLS connection is opened for.
    sni: String,
    /// The client's certificate, those between it and the CA, and its key.
    identity: Option<Identity>,
    /// Without it a body goes out in chunks (HTTP/1.1) or undeclared (HTTP/2).
    declare_length: bool,
}

impl Ask {
    pub fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            host: "a".into(),
            headers: Vec::new(),
            body: Vec::new(),
            sni: "a".into(),
            identity: None,
            declare_length: true,
        }
    }
    pub fn host(mut self, host: &str) -> Self {
        self.host = host.into();
        self
    }
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_ascii_lowercase(), value.into()));
        self
    }
    pub fn body(self, bytes: impl Into<Vec<u8>>) -> Self {
        self.then(Duration::ZERO, bytes)
    }
    pub fn then(mut self, pause: Duration, bytes: impl Into<Vec<u8>>) -> Self {
        self.body.push((pause, bytes.into()));
        self
    }
    pub fn sni(mut self, name: &str) -> Self {
        self.sni = name.into();
        self
    }
    pub fn identity(mut self, identity: Option<Identity>) -> Self {
        self.identity = identity;
        self
    }
    pub fn undeclared(mut self) -> Self {
        self.declare_length = false;
        self
    }
    fn length(&self) -> usize {
        self.body.iter().map(|(_, bytes)| bytes.len()).sum()
    }
}

#[derive(Debug, Default)]
pub struct Answer {
    /// 0 when no whole head arrived.
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub trailers: Vec<(String, String)>,
    /// Why the answer is not a whole one, if it is not.
    pub broken: Option<String>,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    /// The client stopped waiting: whatever else went wrong, that is not how to end.
    pub fn gave_up(&self) -> bool {
        self.broken.as_ref().is_some_and(|why| why.contains("timed out") || why.contains("temporarily unavailable"))
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    /// The status of a whole answer. Anything less fails the test.
    #[track_caller]
    pub fn status(&self) -> u16 {
        assert!(self.broken.is_none(), "not a whole answer: {} {:?} after {} bytes", self.status, self.broken, self.body.len());
        self.status
    }
}

/// Fails the test when the handshake does.
pub fn tls_connect(port: u16, name: &str, alpn: &[u8]) -> openssl::ssl::SslStream<TcpStream> {
    tls_connect_as(port, name, alpn, None)
}

pub fn tls_connect_as(port: u16, name: &str, alpn: &[u8], identity: Option<&Identity>) -> openssl::ssl::SslStream<TcpStream> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    show(&mut connector, identity);
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_alpn_protos(alpn).unwrap();
    connector.build().configure().unwrap().verify_hostname(false).connect(name, connect(port)).unwrap()
}

fn show(connector: &mut openssl::ssl::SslConnectorBuilder, identity: Option<&Identity>) {
    if let Some((certs, key)) = identity {
        connector.set_certificate(&certs[0]).unwrap();
        connector.set_private_key(key).unwrap();
        for between in &certs[1..] {
            connector.add_extra_chain_cert(between.clone()).unwrap();
        }
    }
}

/// Sends the head and body, then reads. A body too large for the sockets on the way is still
/// read while it is sent, as any real client does.
fn over_http1<S: Read + Write + AsTcp>(mut sock: S, request: Ask) -> Answer {
    let mut head = format!("{} {} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n", request.method, request.path, request.host);
    for (name, value) in &request.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let chunked = !request.body.is_empty() && !request.declare_length;
    if chunked {
        head.push_str("transfer-encoding: chunked\r\n");
    } else if !request.body.is_empty() {
        head.push_str(&format!("content-length: {}\r\n", request.length()));
    }
    head.push_str("\r\n");

    let mut pieces = vec![(Duration::ZERO, head.into_bytes())];
    for (pause, bytes) in request.body {
        let framed = if chunked { [format!("{:x}\r\n", bytes.len()).as_bytes(), &bytes, b"\r\n"].concat() } else { bytes };
        pieces.push((pause, framed));
    }
    if chunked {
        pieces.push((Duration::ZERO, b"0\r\n\r\n".to_vec()));
    }

    let mut got = Vec::new();
    let mut sending = true;
    for (pause, bytes) in pieces {
        thread::sleep(pause);
        let mut rest = &bytes[..];
        while sending && !rest.is_empty() {
            sock.tcp().set_write_timeout(Some(Duration::from_millis(200))).unwrap();
            match sock.write(rest) {
                Ok(n) => rest = &rest[n..],
                Err(err) if is_wait(&err) => {
                    sock.tcp().set_read_timeout(Some(Duration::from_millis(1))).unwrap();
                    let mut buf = [0; 65536];
                    if let Ok(n) = sock.read(&mut buf) {
                        got.extend_from_slice(&buf[..n]);
                    }
                }
                // Refused already, perhaps: what was answered is still to be read.
                Err(_) => sending = false,
            }
        }
    }
    sock.tcp().set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut buf = [0; 65536];
    let end = loop {
        match sock.read(&mut buf) {
            Ok(0) => break None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(err) => break Some(err.to_string()),
        }
    };
    parse_http1(&got, request.method == "HEAD", end)
}

fn is_wait(err: &std::io::Error) -> bool {
    matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

/// The TCP socket below, for its timeouts.
pub trait AsTcp {
    fn tcp(&self) -> &TcpStream;
}
impl AsTcp for TcpStream {
    fn tcp(&self) -> &TcpStream {
        self
    }
}
impl AsTcp for openssl::ssl::SslStream<TcpStream> {
    fn tcp(&self) -> &TcpStream {
        self.get_ref()
    }
}

/// `end` is the error that ended reading; none when the gateway closed the connection.
fn parse_http1(mut raw: &[u8], head_only: bool, end: Option<String>) -> Answer {
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        let Ok(httparse::Status::Complete(length)) = resp.parse(raw) else {
            return Answer { broken: Some(format!("no head in {:?} ({end:?})", String::from_utf8_lossy(raw))), ..Answer::default() };
        };
        let status = resp.code.unwrap();
        if (100..200).contains(&status) && status != 101 {
            raw = &raw[length..];
            continue;
        }
        let headers: Vec<(String, String)> =
            resp.headers.iter().map(|h| (h.name.to_ascii_lowercase(), String::from_utf8_lossy(h.value).into_owned())).collect();
        let mut answer = Answer { status, headers, ..Answer::default() };
        let mut rest = &raw[length..];
        if head_only || matches!(status, 204 | 304) {
            answer.broken = (!rest.is_empty()).then(|| "a body where none belongs".into());
            return answer;
        }
        if answer.header("transfer-encoding").is_some() {
            assert!(answer.header("content-length").is_none(), "two lengths: {:?}", answer.headers);
            loop {
                let Some(line) = rest.windows(2).position(|w| w == b"\r\n") else {
                    answer.broken = Some(format!("no last chunk ({end:?})"));
                    return answer;
                };
                let size = usize::from_str_radix(std::str::from_utf8(&rest[..line]).unwrap().split(';').next().unwrap(), 16).unwrap();
                rest = &rest[line + 2..];
                if size == 0 {
                    answer.broken = (rest != b"\r\n").then(|| format!("after the last chunk: {:?}", String::from_utf8_lossy(rest)));
                    return answer;
                }
                answer.body.extend_from_slice(&rest[..size.min(rest.len())]);
                if rest.len() < size + 2 {
                    answer.broken = Some(format!("a chunk cut short ({end:?})"));
                    return answer;
                }
                rest = &rest[size + 2..];
            }
        }
        answer.body = rest.to_vec();
        answer.broken = match answer.header("content-length") {
            Some(length) if length.parse::<usize>().unwrap() != rest.len() => Some(format!("{} of {length} bytes ({end:?})", rest.len())),
            Some(_) => None,
            None => end,
        };
        return answer;
    }
}

fn over_http2(port: u16, request: Ask) -> Answer {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async move {
        let limit = Duration::from_secs(20) + request.body.iter().map(|(pause, _)| *pause).sum::<Duration>();
        let mut answer = Answer::default();
        match tokio::time::timeout(limit, http2_exchange(port, request, &mut answer)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => answer.broken = Some(err.to_string()),
            Err(_) => answer.broken = Some("timed out".into()),
        }
        answer
    })
}

/// An HTTP/2 connection. Fails the test when the gateway does not agree on HTTP/2.
pub async fn h2_connect(port: u16, name: &str) -> h2::client::SendRequest<bytes::Bytes> {
    h2_connect_as(port, name, None).await
}

pub async fn h2_connect_as(port: u16, name: &str, identity: Option<&Identity>) -> h2::client::SendRequest<bytes::Bytes> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    show(&mut connector, identity);
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_alpn_protos(b"\x02h2").unwrap();
    let ssl = connector.build().configure().unwrap().verify_hostname(false).into_ssl(name).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = pingora::tls::tokio_ssl::SslStream::new(ssl, tcp).unwrap();
    std::pin::Pin::new(&mut tls).connect().await.unwrap();
    assert_eq!(tls.ssl().selected_alpn_protocol(), Some(&b"h2"[..]));
    let (client, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    client.ready().await.unwrap()
}

async fn http2_exchange(port: u16, request: Ask, answer: &mut Answer) -> Result<(), h2::Error> {
    let mut client = h2_connect_as(port, &request.sni, request.identity.as_ref()).await;
    let mut head = http::Request::builder().method(&*request.method).uri(format!("https://{}{}", request.host, request.path));
    for (name, value) in &request.headers {
        head = head.header(name, value);
    }
    if request.declare_length && !request.body.is_empty() {
        head = head.header("content-length", request.length());
    }
    let (response, mut body) = client.send_request(head.body(()).unwrap(), request.body.is_empty())?;
    let pieces = request.body;
    let sending = async move {
        let last = pieces.len();
        for (i, (pause, bytes)) in pieces.into_iter().enumerate() {
            tokio::time::sleep(pause).await;
            let mut bytes = bytes::Bytes::from(bytes);
            if bytes.is_empty() && i + 1 == last {
                // The end of the request in a frame of its own.
                let _ = body.send_data(bytes, true);
                return;
            }
            while !bytes.is_empty() {
                body.reserve_capacity(bytes.len());
                // An answer may end the stream before all of it is sent.
                let Some(Ok(room)) = std::future::poll_fn(|cx| body.poll_capacity(cx)).await else { return };
                let piece = bytes.split_to(room.min(bytes.len()));
                if body.send_data(piece, i + 1 == last && bytes.is_empty()).is_err() {
                    return;
                }
            }
        }
    };
    let receiving = async {
        let response = response.await?;
        answer.status = response.status().as_u16();
        let pairs = |map: &http::HeaderMap| -> Vec<(String, String)> {
            map.iter().map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect()
        };
        answer.headers = pairs(response.headers());
        let mut stream = response.into_body();
        while let Some(piece) = stream.data().await {
            let piece = piece?;
            let _ = stream.flow_control().release_capacity(piece.len());
            answer.body.extend_from_slice(&piece);
        }
        if let Some(trailers) = stream.trailers().await? {
            answer.trailers = pairs(&trailers);
        }
        Ok(())
    };
    tokio::pin!(receiving);
    tokio::select! {
        done = &mut receiving => done,
        _ = sending => receiving.await,
    }
}

/// Either side of a scripted backend's connection.
pub trait Wire: Read + Write + Send {
    fn tcp_stream(&self) -> &TcpStream;
}
impl Wire for TcpStream {
    fn tcp_stream(&self) -> &TcpStream {
        self
    }
}
impl Wire for openssl::ssl::SslStream<TcpStream> {
    fn tcp_stream(&self) -> &TcpStream {
        self.get_ref()
    }
}

/// A backend that calls `serve` once per connection, with the first request's head and what
/// came with it. The connection closes when `serve` returns.
pub fn backend(tls: bool, serve: impl Fn(&mut dyn Wire, String, Vec<u8>) + Send + Sync + 'static) -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls.then(|| {
        let ca = hyperbyte_gateway::controller::ca::Ca::generate().unwrap();
        let (crt, key) = ca.issue_server(&["backend".into()]).unwrap();
        let mut acceptor = openssl::ssl::SslAcceptor::mozilla_intermediate_v5(openssl::ssl::SslMethod::tls()).unwrap();
        acceptor.set_certificate(&openssl::x509::X509::from_pem(&crt).unwrap()).unwrap();
        acceptor.set_private_key(&openssl::pkey::PKey::private_key_from_pem(&key).unwrap()).unwrap();
        Arc::new(acceptor.build())
    });
    let serve = Arc::new(serve);
    thread::spawn(move || {
        for sock in listener.incoming().flatten() {
            let (acceptor, serve) = (acceptor.clone(), Arc::clone(&serve));
            thread::spawn(move || {
                let _ = sock.set_nodelay(true);
                let mut sock: Box<dyn Wire> = match acceptor {
                    None => Box::new(sock),
                    Some(acceptor) => match acceptor.accept(sock) {
                        Ok(tls) => Box::new(tls),
                        Err(_) => return,
                    },
                };
                let (mut got, mut buf) = (Vec::new(), [0; 16384]);
                loop {
                    if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let rest = got.split_off(end + 4);
                        return serve(&mut *sock, String::from_utf8_lossy(&got).into_owned(), rest);
                    }
                    match sock.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
            });
        }
    });
    addr
}

/// Read the rest of a request's body, without its framing. None when the client side ended
/// before it was whole.
pub fn read_body(sock: &mut dyn Wire, head: &str, mut got: Vec<u8>) -> Option<Vec<u8>> {
    let head = head.to_ascii_lowercase();
    let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map(|l| l.trim().parse::<usize>().unwrap());
    let chunked = head.contains("transfer-encoding: chunked");
    let mut buf = [0; 65536];
    loop {
        match length {
            Some(length) if got.len() >= length => return Some(got),
            None if !chunked => return Some(got),
            None if got.ends_with(b"\r\n0\r\n\r\n") || got == b"0\r\n\r\n" => return Some(super::dechunk(&got)),
            _ => {}
        }
        match sock.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => return None,
        }
    }
}

/// Make the coming close a reset.
pub fn reset(sock: &dyn Wire) {
    socket2::SockRef::from(sock.tcp_stream()).set_linger(Some(Duration::ZERO)).unwrap();
}

/// A gRPC-like backend, by path: `/echo` returns each message as it comes, then trailers;
/// `/refuse` answers with trailers alone; `/reset` breaks off after a message.
pub fn grpc_backend(tls: bool) -> std::net::SocketAddr {
    use pingora::tls::tokio_ssl::SslStream;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls.then(|| {
        use openssl::ssl::{select_next_proto, AlpnError, SslAcceptor, SslMethod};
        let cert = any_certificate();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert.leaf).unwrap();
        acceptor.set_private_key(&cert.key).unwrap();
        acceptor.set_alpn_select_callback(|_, offered| select_next_proto(b"\x02h2", offered).ok_or(AlpnError::ALERT_FATAL));
        acceptor.build()
    });
    thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            while let Ok((tcp, _)) = listener.accept().await {
                match &acceptor {
                    None => drop(tokio::spawn(serve_grpc(tcp))),
                    Some(acceptor) => {
                        let mut tls = SslStream::new(openssl::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
                        tokio::spawn(async move {
                            if std::pin::Pin::new(&mut tls).accept().await.is_ok() {
                                serve_grpc(tls).await;
                            }
                        });
                    }
                }
            }
        });
    });
    addr
}

async fn serve_grpc(io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    let Ok(mut connection) = h2::server::handshake(io).await else { return };
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        tokio::spawn(async move {
            let head = |status: Option<&str>| {
                let head = http::Response::builder().header("content-type", "application/grpc");
                let te = request.headers().get("te").map_or("none", |v| v.to_str().unwrap()).to_string();
                let head = head.header("seen-te", te);
                status.map_or(head, head_with).body(()).unwrap()
            };
            fn head_with(status: &str) -> http::response::Builder {
                http::Response::builder().header("content-type", "application/grpc").header("grpc-status", status)
            }
            let path = request.uri().path().to_string();
            if path == "/refuse" {
                let _ = respond.send_response(head(Some("7")), true);
                return;
            }
            let Ok(mut answer) = respond.send_response(head(None), false) else { return };
            let mut body = request.into_body();
            while let Some(Ok(message)) = body.data().await {
                let _ = body.flow_control().release_capacity(message.len());
                let _ = answer.send_data(message, false);
                if path == "/reset" {
                    // Not so soon that the head never leaves.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    answer.send_reset(h2::Reason::INTERNAL_ERROR);
                    return;
                }
            }
            let _ = answer.send_trailers(http::HeaderMap::from_iter([
                ("grpc-status".parse().unwrap(), "0".parse().unwrap()),
                ("grpc-message".parse().unwrap(), "fine".parse().unwrap()),
            ]));
        });
    }
}
