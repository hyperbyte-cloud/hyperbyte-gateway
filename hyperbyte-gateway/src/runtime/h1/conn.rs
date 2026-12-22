//! One client connection: request heads in, streamed bodies through bounded buffers.
//!
//! The event loop is edge-triggered, so every I/O attempt runs until `WouldBlock` and
//! readiness is remembered in flags. `drive` keeps moving bytes until nothing changes.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::{Interest, Registry, Token};

use super::dispatch::{dispatch, Action, ProxyTarget, Timeouts};
use super::framing::{
    encode_chunk, parse_request, parse_response, BodyKind, Chunk, ChunkedDecoder, ResponseHead, CHUNK_END, MAX_HEADER_BLOCK, MAX_LINE,
};
use super::ServeOptions;
use crate::plan::{InFlight, LimitSlot, NextUpstream, Plan};

/// Token layout: `slot * TOKENS_PER_CONN` is the client, `+ 1 + k` is upstream cache entry `k`.
pub(super) const TOKENS_PER_CONN: usize = 8;
const MAX_UPSTREAMS: usize = 4;
/// Per-direction buffer high-water mark: above it the producing socket is not read.
const HIGH_WATER: usize = 64 * 1024;
/// A request head may not need more than this many buffered bytes.
const MAX_HEAD_BUFFER: usize = MAX_LINE + MAX_HEADER_BLOCK + 2;
/// ingress-nginx `upstream-keepalive-requests` and `upstream-keepalive-timeout`.
const UPSTREAM_KEEPALIVE_REQUESTS: u32 = 10_000;
const UPSTREAM_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Peer {
    Tcp(SocketAddr),
    Handoff,
}

enum Stream {
    Tcp(mio::net::TcpStream),
    Unix(mio::net::UnixStream),
}

impl Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            Stream::Unix(s) => s.read(buf),
        }
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            Stream::Unix(s) => s.write(buf),
        }
    }

    fn register(&mut self, registry: &Registry, token: Token) -> io::Result<()> {
        let interest = Interest::READABLE | Interest::WRITABLE;
        match self {
            Stream::Tcp(s) => registry.register(s, token, interest),
            Stream::Unix(s) => registry.register(s, token, interest),
        }
    }

    /// `None` while the non-blocking connect is still in progress.
    fn connect_result(&self) -> Option<io::Result<()>> {
        let (err, peer) = match self {
            Stream::Tcp(s) => (s.take_error(), s.peer_addr().map(|_| ())),
            Stream::Unix(s) => (s.take_error(), s.peer_addr().map(|_| ())),
        };
        match err {
            Ok(Some(e)) | Err(e) => return Some(Err(e)),
            Ok(None) => {}
        }
        match peer {
            Ok(()) => Some(Ok(())),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => None,
            Err(e) => Some(Err(e)),
        }
    }
}

struct Upstream {
    peer: Peer,
    stream: Stream,
    connected: bool,
    readable: bool,
    writable: bool,
    busy: bool,
    requests: u32,
    idle_since: Instant,
}

enum ReqBody {
    None,
    Length(u64),
    Chunked(ChunkedDecoder),
}

enum RespBody {
    Head,
    Length(u64),
    Chunked(ChunkedDecoder),
    /// Until the upstream closes.
    Close,
    Done,
}

impl Upstream {
    /// Whether an idle connection is still open, asked of the kernel: the event that says
    /// it closed may still be waiting behind the one being handled.
    fn still_open(&self) -> bool {
        let sock = match &self.stream {
            Stream::Tcp(s) => socket2::SockRef::from(s),
            Stream::Unix(s) => socket2::SockRef::from(s),
        };
        // Readable while idle means closed, or bytes nobody asked for.
        matches!(sock.peek(&mut [std::mem::MaybeUninit::uninit()]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }
}

/// One proxied request.
struct Exchange {
    peer: Peer,
    up: Option<usize>,
    reused: bool,
    connect_start: Option<Instant>,
    /// Bytes for the upstream: the head, then the body. Kept whole while `replayable`.
    out: Vec<u8>,
    out_pos: usize,
    head_len: usize,
    replayable: bool,
    /// Sending the request twice is harmless, or `proxy-next-upstream` allows it.
    repeatable: bool,
    req: ReqBody,
    req_done: bool,
    body_bytes: u64,
    body_limit: u64,
    head_limit: usize,
    resp_in: Vec<u8>,
    resp: RespBody,
    resp_keep_alive: bool,
    /// Bytes of the response head have reached the client buffer.
    started: bool,
    /// Response body is re-chunked for the client (HTTP/1.1 client, chunked or close-delimited upstream).
    rechunk: bool,
    up_eof: bool,
    client_close: bool,
    /// HTTP/1.0 client: no chunked bodies, the response is close-delimited.
    client_v10: bool,
    head_method: bool,
    upgrade: bool,
    timeouts: Timeouts,
    next_upstream: NextUpstream,
    tried: Vec<SocketAddr>,
    backend: String,
    response_headers: Vec<(String, String)>,
    /// Held for its `Drop`: the request's place under `limit-connections`.
    _limit: Option<LimitSlot>,
    /// Held for its `Drop`: the request counted against its endpoint.
    inflight: Option<InFlight>,
    close_upstream: bool,
    last_client_read: Instant,
    last_up_io: Instant,
}

enum State {
    /// Waiting for the next request head.
    Head,
    /// Writing a locally generated response; `close` decides what follows.
    Local {
        close: bool,
    },
    Proxy(Box<Exchange>),
    Tunnel(Box<Exchange>),
    /// Placeholder while an exchange is taken out of `state`.
    Taken,
}

/// The client side of a connection: cleartext, or TLS over the same non-blocking socket.
/// OpenSSL drives the handshake from the first read and reports "would block" the same
/// way the socket does, so the rest of the connection code is unchanged.
enum ClientIo {
    Plain(mio::net::TcpStream),
    /// TLS port, before the ClientHello has been read: the bytes are peeked, not consumed.
    Sniff(mio::net::TcpStream),
    Tls(Box<openssl::ssl::SslStream<mio::net::TcpStream>>),
    /// Handed to the HTTP/2 service.
    Gone,
}

impl ClientIo {
    fn is_tls(&self) -> bool {
        matches!(self, ClientIo::Sniff(_) | ClientIo::Tls(_))
    }
}

fn not_connected() -> io::Error {
    io::Error::from(io::ErrorKind::NotConnected)
}

impl Read for ClientIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            ClientIo::Plain(s) => s.read(buf),
            ClientIo::Tls(s) => s.read(buf),
            ClientIo::Sniff(_) | ClientIo::Gone => Err(not_connected()),
        }
    }
}

impl Write for ClientIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            ClientIo::Plain(s) => s.write(buf),
            ClientIo::Tls(s) => s.write(buf),
            ClientIo::Sniff(_) | ClientIo::Gone => Err(not_connected()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            ClientIo::Plain(s) => s.flush(),
            ClientIo::Tls(s) => s.flush(),
            ClientIo::Sniff(_) | ClientIo::Gone => Ok(()),
        }
    }
}

pub(super) struct Conn {
    slot: usize,
    client: ClientIo,
    peer: SocketAddr,
    client_ip: IpAddr,
    local_ip: Option<IpAddr>,
    c_readable: bool,
    c_writable: bool,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    out_pos: usize,
    upstreams: [Option<Upstream>; MAX_UPSTREAMS],
    state: State,
    requests: u32,
    head_started: Option<Instant>,
    idle_since: Instant,
    last_client_write: Instant,
    opts: Arc<ServeOptions>,
}

/// Closing the connection is the only way an exchange fails hard.
type Alive = Result<bool, ()>;

impl Conn {
    pub(super) fn new(
        registry: &Registry,
        slot: usize,
        mut client: mio::net::TcpStream,
        peer: SocketAddr,
        opts: Arc<ServeOptions>,
        now: Instant,
    ) -> io::Result<Self> {
        let _ = client.set_nodelay(true);
        let local_ip = client.local_addr().ok().map(|a| a.ip());
        registry.register(&mut client, Token(slot * TOKENS_PER_CONN), Interest::READABLE | Interest::WRITABLE)?;
        let client = if opts.tls.is_some() { ClientIo::Sniff(client) } else { ClientIo::Plain(client) };
        Ok(Self {
            slot,
            client,
            peer,
            client_ip: peer.ip(),
            local_ip,
            c_readable: true,
            c_writable: true,
            inbuf: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
            upstreams: Default::default(),
            state: State::Head,
            requests: 0,
            head_started: None,
            idle_since: now,
            last_client_write: now,
            opts,
        })
    }

    /// Handle a readiness event for sub-token `sub` (0 = client, 1.. = upstream cache entry).
    /// Returns false when the connection must be closed.
    pub(super) fn on_event(
        &mut self,
        registry: &Registry,
        sub: usize,
        readable: bool,
        writable: bool,
        now: Instant,
        plan: &Plan,
        scratch: &mut [u8],
    ) -> bool {
        if sub == 0 {
            self.c_readable |= readable;
            self.c_writable |= writable;
        } else if let Some(Some(up)) = self.upstreams.get_mut(sub - 1) {
            up.readable |= readable;
            up.writable |= writable;
            if !up.busy && readable {
                // An idle keep-alive upstream only becomes readable when it closes or misbehaves.
                self.upstreams[sub - 1] = None;
            }
        }
        self.drive(registry, now, plan, scratch).is_ok()
    }

    /// Timers, checked once a second. Returns false when the connection must be closed.
    pub(super) fn on_tick(&mut self, registry: &Registry, now: Instant, plan: &Plan, scratch: &mut [u8]) -> bool {
        for entry in self.upstreams.iter_mut() {
            if entry.as_ref().is_some_and(|up| !up.busy && now - up.idle_since >= UPSTREAM_KEEPALIVE_TIMEOUT) {
                *entry = None;
            }
        }
        let pending_out = self.out_pos < self.out.len();
        if pending_out && now - self.last_client_write >= self.opts.send_timeout {
            return false;
        }
        let state = std::mem::replace(&mut self.state, State::Taken);
        let result = match state {
            State::Head => {
                let (since, limit) = if self.inbuf.is_empty() && self.head_started.is_none() {
                    let limit = if self.requests == 0 { self.opts.client_header_timeout } else { self.opts.keepalive_timeout };
                    (self.idle_since, limit)
                } else {
                    (self.head_started.unwrap_or(self.idle_since), self.opts.client_header_timeout)
                };
                self.state = State::Head;
                if now - since >= limit {
                    Err(())
                } else {
                    Ok(true)
                }
            }
            State::Proxy(ex) => self.tick_exchange(ex, registry, now, plan),
            State::Tunnel(ex) => {
                let idle = now - ex.last_up_io.max(ex.last_client_read);
                let limit = ex.timeouts.read;
                self.state = State::Tunnel(ex);
                if idle >= limit {
                    Err(())
                } else {
                    Ok(true)
                }
            }
            other => {
                self.state = other;
                Ok(true)
            }
        };
        result.is_ok() && self.drive(registry, now, plan, scratch).is_ok()
    }

    fn tick_exchange(&mut self, ex: Box<Exchange>, registry: &Registry, now: Instant, plan: &Plan) -> Alive {
        if !ex.req_done && self.inbuf.is_empty() && now - ex.last_client_read >= self.opts.client_body_timeout {
            return Err(());
        }
        let connecting = ex.connect_start.is_some() && ex.up.is_some_and(|k| self.upstreams[k].as_ref().is_some_and(|u| !u.connected));
        if connecting && now - ex.connect_start.unwrap() >= ex.timeouts.connect {
            return self.upstream_failed(ex, registry, now, plan, Failure::Timeout);
        }
        let waiting_up = ex.up.is_some() && !matches!(ex.resp, RespBody::Done) && !connecting;
        if waiting_up {
            let sending = ex.out_pos < ex.out.len();
            let limit = if sending { ex.timeouts.send } else { ex.timeouts.read };
            if now - ex.last_up_io >= limit {
                return self.upstream_failed(ex, registry, now, plan, Failure::Timeout);
            }
        }
        self.state = State::Proxy(ex);
        Ok(true)
    }

    /// Move bytes until no step makes progress.
    fn drive(&mut self, registry: &Registry, now: Instant, plan: &Plan, scratch: &mut [u8]) -> Alive {
        for _ in 0..64 {
            if !self.sniff(registry, scratch)? {
                return Ok(true);
            }
            let mut progress = self.read_client(now, scratch)?;
            progress |= self.step(registry, now, plan, scratch)?;
            progress |= self.write_client(now)?;
            if !progress {
                return Ok(true);
            }
        }
        Ok(true)
    }

    /// TLS port: route on the ClientHello before any byte is consumed. `Ok(true)` when the
    /// connection is ready for TLS reads, `Ok(false)` while waiting for more of the
    /// ClientHello, `Err` when it was handed to the HTTP/2 service or failed.
    fn sniff(&mut self, registry: &Registry, scratch: &mut [u8]) -> Alive {
        use super::client_hello::{parse, Parse, MAX_HELLO};
        let ClientIo::Sniff(tcp) = &mut self.client else {
            return Ok(true);
        };
        let cap = MAX_HELLO.min(scratch.len());
        let buf = &mut scratch[..cap];
        let n = match tcp.peek(buf) {
            Ok(0) => return Err(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {
                self.c_readable = false;
                return Ok(false);
            }
            Err(_) => return Err(()),
        };
        let h2 = match parse(&buf[..n]) {
            // Peeked bytes stay queued, so only new data brings a new readiness event.
            Parse::Incomplete if n < buf.len() => {
                self.c_readable = false;
                return Ok(false);
            }
            Parse::Hello(hello) => hello.offers_h2,
            // Not TLS, or a ClientHello too large to wait for: the handshake rejects it.
            _ => false,
        };
        let ClientIo::Sniff(mut tcp) = std::mem::replace(&mut self.client, ClientIo::Gone) else {
            unreachable!("checked above");
        };
        if let (true, Some(h2)) = (h2, &self.opts.h2) {
            let _ = registry.deregister(&mut tcp);
            use std::os::fd::{FromRawFd, IntoRawFd};
            // SAFETY: the descriptor comes from `tcp`, which gives up ownership here.
            let socket = unsafe { std::net::TcpStream::from_raw_fd(tcp.into_raw_fd()) };
            if !h2.send(socket, self.peer) {
                log::warn!("HTTP/2 handoff is not running; closing the connection");
            }
            return Err(());
        }
        let Some(acceptor) = &self.opts.tls else {
            return Err(());
        };
        let mut ssl = openssl::ssl::Ssl::new(acceptor.context()).map_err(|_| ())?;
        ssl.set_accept_state();
        self.client = ClientIo::Tls(Box::new(openssl::ssl::SslStream::new(ssl, tcp).map_err(|_| ())?));
        self.c_readable = true;
        Ok(true)
    }

    fn read_client(&mut self, now: Instant, scratch: &mut [u8]) -> Alive {
        if !self.c_readable {
            return Ok(false);
        }
        let cap = match &self.state {
            State::Head => MAX_HEAD_BUFFER,
            State::Local { .. } => return Ok(false),
            State::Proxy(ex) if !ex.req_done => HIGH_WATER,
            // Pipelined requests wait in the buffer; reading also notices a client that left.
            State::Proxy(_) => MAX_HEAD_BUFFER,
            State::Tunnel(ex) if ex.out.len() - ex.out_pos < HIGH_WATER => HIGH_WATER,
            _ => return Ok(false),
        };
        if self.inbuf.len() >= cap {
            return Ok(false);
        }
        let mut progress = false;
        while self.inbuf.len() < cap {
            match self.client.read(scratch) {
                Ok(0) => return Err(()),
                Ok(n) => {
                    self.inbuf.extend_from_slice(&scratch[..n]);
                    progress = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.c_readable = false;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(()),
            }
        }
        if progress {
            match &mut self.state {
                State::Proxy(ex) | State::Tunnel(ex) => ex.last_client_read = now,
                State::Head if self.head_started.is_none() => self.head_started = Some(now),
                _ => {}
            }
        }
        Ok(progress)
    }

    fn write_client(&mut self, now: Instant) -> Alive {
        let mut progress = false;
        while self.c_writable && self.out_pos < self.out.len() {
            match self.client.write(&self.out[self.out_pos..]) {
                Ok(0) => return Err(()),
                Ok(n) => {
                    self.out_pos += n;
                    self.last_client_write = now;
                    progress = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.c_writable = false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(()),
            }
        }
        if self.out_pos == self.out.len() && !self.out.is_empty() {
            self.out.clear();
            self.out_pos = 0;
        }
        Ok(progress)
    }

    fn queue_client(&mut self, bytes: &[u8], now: Instant) {
        if self.out_pos == self.out.len() {
            self.last_client_write = now;
        }
        self.out.extend_from_slice(bytes);
    }

    fn client_backlog(&self) -> usize {
        self.out.len() - self.out_pos
    }

    /// Advance the state machine once.
    fn step(&mut self, registry: &Registry, now: Instant, plan: &Plan, scratch: &mut [u8]) -> Alive {
        let state = std::mem::replace(&mut self.state, State::Taken);
        match state {
            State::Head => {
                self.state = State::Head;
                if self.inbuf.is_empty() {
                    return Ok(false);
                }
                self.start_request(now, plan)
            }
            State::Local { close } => {
                if self.client_backlog() > 0 {
                    self.state = State::Local { close };
                    return Ok(false);
                }
                if close {
                    return Err(());
                }
                self.finish_request(now);
                Ok(true)
            }
            State::Proxy(ex) => self.step_exchange(ex, registry, now, plan, scratch),
            State::Tunnel(ex) => self.step_tunnel(ex, now, scratch),
            State::Taken => unreachable!("state left taken"),
        }
    }

    fn finish_request(&mut self, now: Instant) {
        self.requests += 1;
        self.state = State::Head;
        self.idle_since = now;
        self.head_started = if self.inbuf.is_empty() { None } else { Some(now) };
    }

    fn local_reply(&mut self, status: u16, body: &str, extra: &[(&'static str, String)], close: bool, now: Instant) {
        let reason = http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("");
        let mut head = format!("HTTP/1.1 {status} {reason}\r\nDate: {}\r\n", http_date());
        let typed = extra.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        if !body.is_empty() && !typed {
            head.push_str("Content-Type: text/plain\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\nConnection: {}\r\n", body.len(), if close { "close" } else { "keep-alive" }));
        for (name, value) in extra {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        self.queue_client(head.as_bytes(), now);
        self.queue_client(body.as_bytes(), now);
        self.state = State::Local { close };
    }

    fn start_request(&mut self, now: Instant, plan: &Plan) -> Alive {
        let head = match parse_request(&self.inbuf) {
            Err(err) => {
                self.inbuf.clear();
                let body = match err.status() {
                    414 => "request-uri too large\n",
                    501 => "not implemented\n",
                    _ => "bad request\n",
                };
                self.local_reply(err.status(), body, &[], true, now);
                return Ok(true);
            }
            Ok(None) => return Ok(false),
            Ok(Some(head)) => head,
        };
        let last_allowed = self.requests + 1 >= self.opts.keepalive_requests;
        let client_close = !head.keep_alive || last_allowed;
        let has_body = head.body != BodyKind::None;
        let head_len = head.head_len;
        let version = head.version;
        let body = head.body;
        let expect = head.expect_continue && version == 1 && has_body;
        let head_method = head.method.eq_ignore_ascii_case("HEAD");
        let upgrade = head.upgrade;
        let idempotent = matches!(head.method, "GET" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "TRACE");
        let action = dispatch(plan, &head, self.client_ip, self.local_ip, self.client.is_tls(), self.opts.handoff.is_some());
        drop(head);
        self.inbuf.drain(..head_len);
        let target = match action {
            Action::Reply { status, body, extra } => {
                // The body was not read; closing keeps the stream in sync.
                let close = client_close || has_body;
                if close {
                    self.inbuf.clear();
                }
                self.local_reply(status, body, &extra, close, now);
                return Ok(true);
            }
            Action::Proxy(target) => target,
            Action::Handoff { head, timeouts, body_limit, head_limit } => {
                if self.opts.handoff.is_none() {
                    self.local_reply(502, "upstream protocol is not http\n", &[], true, now);
                    return Ok(true);
                }
                ProxyTarget {
                    addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                    head,
                    response_headers: Vec::new(),
                    limit: None,
                    inflight: None,
                    timeouts,
                    next_upstream: NextUpstream { error: false, timeout: false, non_idempotent: false, tries: 1 },
                    body_limit,
                    head_limit,
                    backend: String::new(),
                    close_upstream: false,
                }
            }
        };
        let peer = if target.addr.port() == 0 { Peer::Handoff } else { Peer::Tcp(target.addr) };
        if expect {
            self.queue_client(b"HTTP/1.1 100 Continue\r\n\r\n", now);
        }
        let req = match body {
            BodyKind::Length(n) => ReqBody::Length(n),
            BodyKind::Chunked => ReqBody::Chunked(ChunkedDecoder::new()),
            _ => ReqBody::None,
        };
        let mut next_upstream = target.next_upstream;
        let repeatable = idempotent || next_upstream.non_idempotent;
        if !repeatable {
            next_upstream.error = false;
            next_upstream.timeout = false;
        }
        let head_len_out = target.head.len();
        let ex = Exchange {
            peer,
            up: None,
            reused: false,
            connect_start: None,
            out: target.head,
            out_pos: 0,
            head_len: head_len_out,
            replayable: true,
            repeatable,
            req_done: matches!(req, ReqBody::None),
            req,
            body_bytes: 0,
            body_limit: target.body_limit,
            head_limit: target.head_limit,
            resp_in: Vec::new(),
            resp: RespBody::Head,
            resp_keep_alive: false,
            started: false,
            rechunk: false,
            up_eof: false,
            client_close,
            client_v10: version == 0,
            head_method,
            upgrade,
            timeouts: target.timeouts,
            next_upstream,
            tried: Vec::new(),
            backend: target.backend,
            response_headers: target.response_headers,
            _limit: target.limit,
            inflight: target.inflight,
            close_upstream: target.close_upstream,
            last_client_read: now,
            last_up_io: now,
        };
        self.state = State::Proxy(Box::new(ex));
        Ok(true)
    }

    fn step_exchange(&mut self, mut ex: Box<Exchange>, registry: &Registry, now: Instant, plan: &Plan, scratch: &mut [u8]) -> Alive {
        let mut progress = match self.move_request_body(&mut ex) {
            Ok(p) => p,
            Err(status) => {
                self.drop_upstream(&mut ex);
                return self.fail(ex, status);
            }
        };
        if ex.up.is_none() && (ex.req_done || ex.out.len() >= ex.head_len + HIGH_WATER) {
            if self.connect(&mut ex, registry, now).is_err() {
                return self.upstream_failed(ex, registry, now, plan, Failure::Error);
            }
            progress = true;
        }
        if let Some(k) = ex.up {
            let io = self
                .finish_connect(&mut ex, k)
                .and_then(|p| Ok(p | self.write_upstream(&mut ex, k, now)?))
                .and_then(|p| Ok(p | self.read_upstream(&mut ex, k, now, scratch)?));
            match io {
                Ok(p) => progress |= p,
                Err(()) => return self.upstream_failed(ex, registry, now, plan, Failure::Error),
            }
        }
        match self.relay_response(&mut ex, now) {
            Ok(RespStep::Continue(p)) => progress |= p,
            Ok(RespStep::Upgrade) => {
                self.state = State::Tunnel(ex);
                return Ok(true);
            }
            Err(()) if ex.started => return Err(()),
            // The upstream closed before a response head: a connection error.
            Err(()) if ex.up_eof => return self.upstream_failed(ex, registry, now, plan, Failure::Error),
            // An invalid response head is not retried (`invalid_header` is not in the nginx default).
            Err(()) => {
                self.drop_upstream(&mut ex);
                return self.fail(ex, 502);
            }
        }
        if matches!(ex.resp, RespBody::Done) {
            self.release_upstream(&mut ex, now);
            if !ex.req_done {
                // The rest of the request body was never read: the stream cannot be resynced.
                ex.client_close = true;
            }
            if self.client_backlog() == 0 {
                let close = ex.client_close;
                drop(ex);
                if close {
                    return Err(());
                }
                self.finish_request(now);
                return Ok(true);
            }
        }
        self.state = State::Proxy(ex);
        Ok(progress)
    }

    /// Request body bytes from the client buffer into the upstream buffer, re-chunked.
    fn move_request_body(&mut self, ex: &mut Exchange) -> Result<bool, u16> {
        let mut progress = false;
        while !ex.req_done && !self.inbuf.is_empty() && ex.out.len() - ex.out_pos < HIGH_WATER {
            match &mut ex.req {
                ReqBody::None => ex.req_done = true,
                ReqBody::Length(remaining) => {
                    let take = (*remaining).min(self.inbuf.len() as u64) as usize;
                    ex.out.extend_from_slice(&self.inbuf[..take]);
                    self.inbuf.drain(..take);
                    *remaining -= take as u64;
                    ex.body_bytes += take as u64;
                    ex.req_done = *remaining == 0;
                }
                ReqBody::Chunked(decoder) => {
                    let (used, chunk) = decoder.feed(&self.inbuf).map_err(|e| e.status())?;
                    match chunk {
                        Chunk::Data(data) => {
                            ex.body_bytes += data.len() as u64;
                            encode_chunk(&mut ex.out, data);
                        }
                        Chunk::End => {
                            ex.out.extend_from_slice(CHUNK_END);
                            ex.req_done = true;
                        }
                        Chunk::NeedMore => {}
                    }
                    self.inbuf.drain(..used);
                }
            }
            progress = true;
            if ex.body_bytes > ex.body_limit {
                return Err(413);
            }
        }
        if ex.out.len() > ex.head_len + HIGH_WATER {
            ex.replayable = false;
        }
        Ok(progress)
    }

    fn connect(&mut self, ex: &mut Exchange, registry: &Registry, now: Instant) -> Result<(), ()> {
        ex.last_up_io = now;
        while let Some(k) = self.upstreams.iter().position(|u| u.as_ref().is_some_and(|u| !u.busy && u.peer == ex.peer)) {
            // A request that must not be sent twice cannot be replayed if this connection
            // turns out to be closed, so look first.
            if !ex.repeatable && !self.upstreams[k].as_ref().is_some_and(Upstream::still_open) {
                self.upstreams[k] = None;
                continue;
            }
            let up = self.upstreams[k].as_mut().unwrap();
            up.busy = true;
            ex.up = Some(k);
            ex.reused = true;
            ex.connect_start = None;
            return Ok(());
        }
        let mut stream = match ex.peer {
            Peer::Tcp(addr) => {
                ex.tried.push(addr);
                let stream = mio::net::TcpStream::connect(addr).map_err(|_| ())?;
                let _ = stream.set_nodelay(true);
                Stream::Tcp(stream)
            }
            Peer::Handoff => {
                let path = self.opts.handoff.as_ref().ok_or(())?;
                Stream::Unix(mio::net::UnixStream::connect(path).map_err(|_| ())?)
            }
        };
        let k = match self.upstreams.iter().position(Option::is_none) {
            Some(k) => k,
            None => self.upstreams.iter().position(|u| u.as_ref().is_some_and(|u| !u.busy)).ok_or(())?,
        };
        self.upstreams[k] = None;
        stream.register(registry, Token(self.slot * TOKENS_PER_CONN + 1 + k)).map_err(|_| ())?;
        self.upstreams[k] = Some(Upstream {
            peer: ex.peer,
            stream,
            connected: false,
            readable: false,
            writable: false,
            busy: true,
            requests: 0,
            idle_since: now,
        });
        ex.up = Some(k);
        ex.reused = false;
        ex.connect_start = Some(now);
        Ok(())
    }

    fn finish_connect(&mut self, ex: &mut Exchange, k: usize) -> Alive {
        let up = self.upstreams[k].as_mut().ok_or(())?;
        if up.connected {
            return Ok(false);
        }
        if !up.writable && !up.readable {
            return Ok(false);
        }
        match up.stream.connect_result() {
            None => {
                up.writable = false;
                up.readable = false;
                Ok(false)
            }
            Some(Ok(())) => {
                up.connected = true;
                ex.connect_start = None;
                Ok(true)
            }
            Some(Err(_)) => Err(()),
        }
    }

    fn write_upstream(&mut self, ex: &mut Exchange, k: usize, now: Instant) -> Alive {
        let up = self.upstreams[k].as_mut().ok_or(())?;
        if !up.connected {
            return Ok(false);
        }
        let mut progress = false;
        while up.writable && ex.out_pos < ex.out.len() {
            match up.stream.write(&ex.out[ex.out_pos..]) {
                Ok(0) => return Err(()),
                Ok(n) => {
                    ex.out_pos += n;
                    ex.last_up_io = now;
                    progress = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => up.writable = false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(()),
            }
        }
        if !ex.replayable && ex.out_pos > 0 {
            ex.out.drain(..ex.out_pos);
            ex.out_pos = 0;
        }
        Ok(progress)
    }

    fn read_upstream(&mut self, ex: &mut Exchange, k: usize, now: Instant, scratch: &mut [u8]) -> Alive {
        let backlog = self.client_backlog();
        let up = self.upstreams[k].as_mut().ok_or(())?;
        if !up.connected || ex.up_eof || matches!(ex.resp, RespBody::Done) {
            return Ok(false);
        }
        let mut progress = false;
        // A response head may need up to `proxy-buffer-size` bytes before it parses.
        let cap = if matches!(ex.resp, RespBody::Head) { HIGH_WATER.max(ex.head_limit + 1) } else { HIGH_WATER };
        while up.readable && ex.resp_in.len() < cap && backlog < HIGH_WATER {
            match up.stream.read(scratch) {
                Ok(0) => {
                    ex.up_eof = true;
                    progress = true;
                    break;
                }
                Ok(n) => {
                    ex.resp_in.extend_from_slice(&scratch[..n]);
                    ex.last_up_io = now;
                    progress = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => up.readable = false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(()),
            }
        }
        Ok(progress)
    }

    /// Parse the response head and move body bytes to the client buffer.
    fn relay_response(&mut self, ex: &mut Exchange, now: Instant) -> Result<RespStep, ()> {
        let mut progress = false;
        while matches!(ex.resp, RespBody::Head) {
            let method = if ex.head_method { "HEAD" } else { "GET" };
            let parsed = parse_response(&ex.resp_in, method, ex.head_limit).map_err(|_| ())?;
            let Some(rh) = parsed else {
                if ex.up_eof {
                    return Err(());
                }
                return Ok(RespStep::Continue(progress));
            };
            let head_len = rh.head_len;
            if (100..200).contains(&rh.status) && rh.status != 101 {
                ex.resp_in.drain(..head_len);
                progress = true;
                continue;
            }
            if rh.status == 101 {
                if !ex.upgrade {
                    return Err(());
                }
                let head = client_head(ex, &rh, HeadFraming::Upgrade);
                drop(rh);
                ex.resp_in.drain(..head_len);
                self.queue_client(&head, now);
                let rest = std::mem::take(&mut ex.resp_in);
                self.queue_client(&rest, now);
                ex.started = true;
                ex.replayable = false;
                if ex.out_pos > 0 {
                    ex.out.drain(..ex.out_pos);
                    ex.out_pos = 0;
                }
                return Ok(RespStep::Upgrade);
            }
            let (resp, framing) = match rh.body {
                BodyKind::None => (RespBody::Done, HeadFraming::NoBody),
                BodyKind::Length(0) => (RespBody::Done, HeadFraming::Length(0)),
                BodyKind::Length(n) => (RespBody::Length(n), HeadFraming::Length(n)),
                BodyKind::Chunked => (RespBody::Chunked(ChunkedDecoder::new()), HeadFraming::Stream),
                BodyKind::CloseDelimited | BodyKind::Tunnel => (RespBody::Close, HeadFraming::Stream),
            };
            if matches!(framing, HeadFraming::Stream) {
                if ex.client_v10 {
                    ex.client_close = true;
                } else {
                    ex.rechunk = true;
                }
            }
            ex.resp_keep_alive = rh.keep_alive;
            let head = client_head(ex, &rh, framing);
            drop(rh);
            ex.resp_in.drain(..head_len);
            self.queue_client(&head, now);
            ex.resp = resp;
            ex.started = true;
            progress = true;
        }
        let mut piece = Vec::new();
        while self.client_backlog() < HIGH_WATER && !ex.resp_in.is_empty() {
            piece.clear();
            match &mut ex.resp {
                RespBody::Length(remaining) => {
                    let take = (*remaining).min(ex.resp_in.len() as u64) as usize;
                    piece.extend_from_slice(&ex.resp_in[..take]);
                    ex.resp_in.drain(..take);
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        ex.resp = RespBody::Done;
                    }
                }
                RespBody::Chunked(decoder) => {
                    let (used, chunk) = decoder.feed(&ex.resp_in).map_err(|_| ())?;
                    match chunk {
                        Chunk::Data(data) if ex.rechunk => encode_chunk(&mut piece, data),
                        Chunk::Data(data) => piece.extend_from_slice(data),
                        Chunk::End => {
                            if ex.rechunk {
                                piece.extend_from_slice(CHUNK_END);
                            }
                            ex.resp = RespBody::Done;
                        }
                        Chunk::NeedMore => {}
                    }
                    ex.resp_in.drain(..used);
                }
                RespBody::Close => {
                    if ex.rechunk {
                        encode_chunk(&mut piece, &ex.resp_in);
                    } else {
                        piece.extend_from_slice(&ex.resp_in);
                    }
                    ex.resp_in.clear();
                }
                RespBody::Head | RespBody::Done => break,
            }
            self.queue_client(&piece, now);
            progress = true;
        }
        if ex.up_eof && ex.resp_in.is_empty() {
            match ex.resp {
                RespBody::Close => {
                    if ex.rechunk {
                        self.queue_client(CHUNK_END, now);
                    }
                    ex.resp = RespBody::Done;
                    ex.resp_keep_alive = false;
                    progress = true;
                }
                RespBody::Length(_) | RespBody::Chunked(_) => {
                    // Truncated by the upstream: the client sees it as a closed connection, as with nginx.
                    ex.resp = RespBody::Done;
                    ex.resp_keep_alive = false;
                    ex.client_close = true;
                    progress = true;
                }
                _ => {}
            }
        }
        Ok(RespStep::Continue(progress))
    }

    /// Return the upstream to the idle cache when the exchange left it in a clean state.
    fn release_upstream(&mut self, ex: &mut Exchange, now: Instant) {
        let Some(k) = ex.up.take() else {
            return;
        };
        let reusable = ex.resp_keep_alive && ex.req_done && !ex.close_upstream && !ex.up_eof && ex.resp_in.is_empty();
        match self.upstreams[k].as_mut() {
            Some(up) if reusable && up.requests + 1 < UPSTREAM_KEEPALIVE_REQUESTS => {
                up.busy = false;
                up.requests += 1;
                up.idle_since = now;
            }
            _ => self.upstreams[k] = None,
        }
    }

    fn drop_upstream(&mut self, ex: &mut Exchange) {
        if let Some(k) = ex.up.take() {
            self.upstreams[k] = None;
        }
    }

    /// The upstream could not be reached, broke, or timed out before the response started.
    /// Replays on a fresh connection when a cached one was stale, then tries the next
    /// endpoint as `proxy-next-upstream` allows, then answers 502 or 504.
    fn upstream_failed(&mut self, mut ex: Box<Exchange>, registry: &Registry, now: Instant, plan: &Plan, why: Failure) -> Alive {
        if ex.started {
            return Err(());
        }
        // The upstream may have acted on a request it was sent before it closed, so once any
        // byte is out only a repeatable request is replayed (as nginx's non_idempotent rule).
        let unsent = ex.out_pos == 0;
        let stale = why == Failure::Error && ex.reused && ex.replayable && ex.resp_in.is_empty() && (ex.repeatable || unsent);
        self.drop_upstream(&mut ex);
        ex.out_pos = 0;
        ex.up_eof = false;
        ex.resp_in.clear();
        ex.reused = false;
        ex.connect_start = None;
        if stale {
            // A cached keep-alive connection the upstream had already closed: replay once on a fresh one.
            if let Peer::Tcp(addr) = ex.peer {
                ex.tried.retain(|a| *a != addr);
            }
            return match self.connect(&mut ex, registry, now) {
                Ok(()) => {
                    self.state = State::Proxy(ex);
                    Ok(true)
                }
                Err(()) => self.upstream_failed(ex, registry, now, plan, Failure::Error),
            };
        }
        let status = if why == Failure::Timeout { 504 } else { 502 };
        let Peer::Tcp(addr) = ex.peer else {
            return self.fail(ex, status);
        };
        let Some(handle) = plan.backends.get(ex.backend.as_str()) else {
            return self.fail(ex, status);
        };
        let set = handle.set.load();
        if let Some(index) = set.endpoints.iter().position(|ep| ep.addr == addr) {
            set.note_failure(index);
        }
        let reason_ok = match why {
            Failure::Error => ex.next_upstream.error,
            Failure::Timeout => ex.next_upstream.timeout,
        };
        let retry = reason_ok && ex.replayable && ex.req_done && ex.next_upstream.allows(ex.tried.len(), set.endpoints.len());
        let next = if retry { set.select(None, &ex.tried, None).map(|i| (set.endpoints[i].addr, set.track(i))) } else { None };
        drop(set);
        let Some((next, inflight)) = next else {
            return self.fail(ex, status);
        };
        ex.peer = Peer::Tcp(next);
        ex.inflight = inflight;
        match self.connect(&mut ex, registry, now) {
            Ok(()) => {
                self.state = State::Proxy(ex);
                Ok(true)
            }
            Err(()) => self.upstream_failed(ex, registry, now, plan, Failure::Error),
        }
    }

    /// Answer with an error and close, or just close when the response already started.
    fn fail(&mut self, ex: Box<Exchange>, status: u16) -> Alive {
        if ex.started {
            return Err(());
        }
        drop(ex);
        self.inbuf.clear();
        let body = match status {
            413 => "payload too large\n",
            504 => "gateway timeout\n",
            400 => "bad request\n",
            _ => "bad gateway\n",
        };
        self.local_reply(status, body, &[], true, Instant::now());
        Ok(true)
    }

    fn step_tunnel(&mut self, mut ex: Box<Exchange>, now: Instant, scratch: &mut [u8]) -> Alive {
        let Some(k) = ex.up else {
            return Err(());
        };
        let mut progress = false;
        if !self.inbuf.is_empty() {
            ex.out.extend_from_slice(&self.inbuf);
            self.inbuf.clear();
            progress = true;
        }
        progress |= self.write_upstream(&mut ex, k, now)?;
        let backlog = self.client_backlog();
        let up = self.upstreams[k].as_mut().ok_or(())?;
        let mut eof = false;
        let mut got = 0;
        if up.readable && backlog < HIGH_WATER {
            match up.stream.read(scratch) {
                Ok(0) => eof = true,
                Ok(n) => got = n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => up.readable = false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => eof = true,
            }
        }
        if got > 0 {
            self.queue_client(&scratch[..got], now);
            ex.last_up_io = now;
            progress = true;
        }
        if eof {
            drop(ex);
            self.state = State::Local { close: true };
            return Ok(true);
        }
        self.state = State::Tunnel(ex);
        Ok(progress)
    }
}

enum RespStep {
    Continue(bool),
    Upgrade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// Connect refused or reset, or the upstream closed before a response head.
    Error,
    /// `proxy-connect-timeout`, `proxy-send-timeout` or `proxy-read-timeout` before a response head.
    Timeout,
}

enum HeadFraming {
    NoBody,
    Length(u64),
    /// Chunked to an HTTP/1.1 client, close-delimited to an HTTP/1.0 client.
    Stream,
    Upgrade,
}

/// RFC 9110 HTTP-date for the current second, formatted once per second per thread.
fn http_date() -> String {
    thread_local! {
        static CACHE: std::cell::RefCell<(i64, String)> = const { std::cell::RefCell::new((i64::MIN, String::new())) };
    }
    let now = k8s_openapi::jiff::Timestamp::now();
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.0 != now.as_second() {
            *cache = (now.as_second(), now.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string());
        }
        cache.1.clone()
    })
}

/// The response head the client sees: upstream end-to-end headers, the route's
/// response headers, and framing and `Connection` written by the proxy.
fn client_head(ex: &Exchange, rh: &ResponseHead<'_>, framing: HeadFraming) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", rh.status, rh.reason).as_bytes());
    let push = |out: &mut Vec<u8>, name: &str, value: &[u8]| {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    };
    for (name, value) in &rh.headers {
        push(&mut out, name, value);
    }
    for (name, value) in &ex.response_headers {
        push(&mut out, name, value.as_bytes());
    }
    match framing {
        HeadFraming::NoBody => {
            if let Some(n) = rh.content_length.filter(|_| rh.status != 204 && rh.status >= 200) {
                push(&mut out, "Content-Length", n.to_string().as_bytes());
            }
        }
        HeadFraming::Length(n) => push(&mut out, "Content-Length", n.to_string().as_bytes()),
        HeadFraming::Stream if !ex.client_v10 => push(&mut out, "Transfer-Encoding", b"chunked"),
        HeadFraming::Stream => {}
        HeadFraming::Upgrade => {
            push(&mut out, "Connection", b"upgrade");
            out.extend_from_slice(b"\r\n");
            return out;
        }
    }
    let close = ex.client_close || (matches!(framing, HeadFraming::Stream) && ex.client_v10);
    push(&mut out, "Connection", if close { b"close" } else { b"keep-alive" });
    out.extend_from_slice(b"\r\n");
    out
}
