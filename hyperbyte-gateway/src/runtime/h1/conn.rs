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
use super::pool::{Peer, Pool};
use super::ServeOptions;
use crate::metrics::{self, Outcome, RouteMetrics};
use crate::plan::{self, ClientCert, InFlight, LimitSlot, NextUpstream, Plan};

/// Per-direction buffer high-water mark: above it the producing socket is not read.
const HIGH_WATER: usize = 64 * 1024;
/// A request head may not need more than this many buffered bytes.
const MAX_HEAD_BUFFER: usize = MAX_LINE + MAX_HEADER_BLOCK + 2;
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

/// One proxied request.
struct Exchange {
    peer: Peer,
    /// The connection came from the pool.
    reused: bool,
    /// Do not use the pool: a pooled connection already failed this request.
    fresh: bool,
    connect_start: Option<Instant>,
    /// Bytes for the upstream: the head, then the body. Kept whole while `replayable`.
    out: Vec<u8>,
    out_pos: usize,
    head_len: usize,
    replayable: bool,
    /// Some backend was sent some of the request.
    sent: bool,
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
    /// The connection broke rather than ended, so an answer without a length is incomplete.
    up_reset: bool,
    /// The backend takes no more of the request. It may have answered already.
    write_failed: bool,
    client_close: bool,
    /// HTTP/1.0 client: no chunked bodies, the response is close-delimited.
    client_v10: bool,
    head_method: bool,
    upgrade: bool,
    timeouts: Timeouts,
    next_upstream: NextUpstream,
    tried: Vec<SocketAddr>,
    backend: String,
    response_headers: Vec<(&'static str, String)>,
    /// Held for its `Drop`: the request's place under `limit-connections`.
    _limit: Option<LimitSlot>,
    /// Held for its `Drop`: the request counted against its endpoint.
    inflight: Option<InFlight>,
    close_upstream: bool,
    metrics: Arc<RouteMetrics>,
    /// First byte of the request.
    arrived: Instant,
    /// When the first backend was tried, and how long until a response head came.
    sent_at: Option<Instant>,
    header_took: Option<Duration>,
    /// Sent to the client; 0 until there is one.
    status: u16,
    /// Response body bytes, without chunk framing.
    bytes_out: u64,
    last_client_read: Instant,
    last_up_io: Instant,
}

impl Exchange {
    /// No more of the request is taken from the client until some of it is sent, so this is
    /// also when a backend connection is due: a gap between the two would leave the request
    /// waiting for good.
    fn request_buffer_full(&self) -> bool {
        self.out.len() - self.out_pos >= HIGH_WATER
    }

    /// Whether another endpoint may be sent this request: one that never got a byte cannot
    /// have acted on it, and otherwise it has to be repeatable. All of it must still be here.
    fn may_be_resent(&self) -> bool {
        !self.sent || self.repeatable && self.replayable && self.req_done
    }

    /// An endpoint not tried yet, while `proxy-next-upstream-tries` allows one.
    fn next_endpoint(&self, plan: &Plan) -> Option<(SocketAddr, Option<InFlight>)> {
        let set = plan.backends.get(self.backend.as_str())?.set.load();
        if !self.next_upstream.allows(self.tried.len(), set.endpoints.len()) {
            return None;
        }
        set.select(None, &self.tried, None).map(|i| (set.endpoints[i].addr, set.track(i)))
    }

    /// The endpoint in use failed, which counts against it for others too.
    fn note_failure(&self, plan: &Plan) {
        let (Peer::Tcp(addr), Some(handle)) = (self.peer, plan.backends.get(self.backend.as_str())) else {
            return;
        };
        let set = handle.set.load();
        if let Some(index) = set.endpoints.iter().position(|ep| ep.addr == addr) {
            set.note_failure(index);
        }
    }

    /// The backend's response head arrived. Pingora's own records cover a handoff.
    fn answered(&mut self, status: u16, now: Instant) {
        if self.peer != Peer::Handoff {
            self.status = status;
            self.header_took = self.sent_at.map(|at| now.saturating_duration_since(at));
        }
    }
}

impl Drop for Exchange {
    /// Every exchange ends here, whether it finished, failed or lost its client.
    fn drop(&mut self) {
        let status = match self.status {
            // Pingora records what it was handed, unless it never answered.
            0 if self.peer == Peer::Handoff => return,
            0 => 499,
            status => status,
        };
        self.metrics.record(Outcome {
            status,
            took: self.arrived.elapsed(),
            header_took: self.header_took,
            bytes_in: self.body_bytes,
            bytes_out: self.bytes_out,
        });
    }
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
    /// Answered while the client was still sending. Closing now would reset the connection
    /// and could take the answer with it, so what still comes is read and dropped.
    Linger {
        since: Instant,
        last: Instant,
    },
    /// Placeholder while an exchange is taken out of `state`.
    Taken,
}

/// The client side of a connection: cleartext, or TLS over the same non-blocking socket.
/// OpenSSL drives the handshake from the first read and reports "would block" the same
/// way the socket does, so the rest of the connection code is unchanged.
/// The socket under TLS. OpenSSL reads until it is told to wait; this tells it so without
/// asking the kernel, once a read has emptied the socket.
struct Quiet {
    tcp: mio::net::TcpStream,
    /// Nothing to read until the next event.
    emptied: bool,
    /// The client closed or broke: no event will follow, so reads go on to the end.
    closed: bool,
}

impl Read for Quiet {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.emptied {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = self.tcp.read(buf)?;
        self.emptied = n > 0 && n < buf.len() && !self.closed;
        Ok(n)
    }
}

impl Write for Quiet {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

enum ClientIo {
    Plain(mio::net::TcpStream),
    /// TLS port, before the ClientHello has been read: the bytes are peeked, not consumed.
    Sniff(mio::net::TcpStream),
    Tls(Box<openssl::ssl::SslStream<Quiet>>),
    /// Handed to the HTTP/2 service.
    Gone,
}

impl ClientIo {
    fn is_tls(&self) -> bool {
        matches!(self, ClientIo::Sniff(_) | ClientIo::Tls(_))
    }
}

impl ClientIo {
    /// Tell the client nothing more will come, and keep reading.
    fn finish_writing(&mut self) {
        let socket = match self {
            ClientIo::Plain(s) => s,
            ClientIo::Tls(s) => {
                let _ = s.shutdown();
                &mut s.get_mut().tcp
            }
            ClientIo::Sniff(_) | ClientIo::Gone => return,
        };
        let _ = socket.shutdown(std::net::Shutdown::Write);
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
    /// The port that a PROXY header says the client connected to.
    asked_port: Option<u16>,
    /// The client's certificate, once a host asks for one.
    cert: Option<Box<ClientCert>>,
    /// Nothing has been read yet: with `use-proxy-protocol` a PROXY header comes first.
    untouched: bool,
    local_ip: Option<IpAddr>,
    c_readable: bool,
    /// The kernel has said that the client closed or broke.
    c_closed: bool,
    c_writable: bool,
    /// The client of a tunnel sends no more.
    c_eof: bool,
    /// Since when both that and the backend knows it.
    tunnel_ended: Option<Instant>,
    /// The client may still be sending the request that `State::Local` answers.
    unread: bool,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    out_pos: usize,
    /// Pool key of the backend connection the current exchange uses.
    up: Option<usize>,
    state: State,
    requests: u32,
    head_started: Option<Instant>,
    idle_since: Instant,
    last_client_write: Instant,
    /// Stopped with work left, to let other connections run.
    unfinished: bool,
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
        let peer = super::net::canonical(peer);
        let local_ip = client.local_addr().ok().map(|a| a.ip().to_canonical());
        registry.register(&mut client, Token(slot), Interest::READABLE | Interest::WRITABLE)?;
        let client = if opts.tls.is_some() { ClientIo::Sniff(client) } else { ClientIo::Plain(client) };
        Ok(Self {
            slot,
            client,
            peer,
            asked_port: None,
            cert: None,
            untouched: true,
            local_ip,
            c_readable: true,
            c_closed: false,
            c_writable: true,
            c_eof: false,
            tunnel_ended: None,
            unread: false,
            inbuf: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
            up: None,
            state: State::Head,
            requests: 0,
            head_started: None,
            idle_since: now,
            last_client_write: now,
            unfinished: false,
            opts,
        })
    }

    /// The backend connection in use, for the event loop to close with the client.
    pub(super) fn upstream(&self) -> Option<usize> {
        self.up
    }

    /// Between requests, with nothing of the next one here yet.
    pub(super) fn is_idle(&self) -> bool {
        matches!(self.state, State::Head) && self.inbuf.is_empty() && self.client_backlog() == 0
    }

    /// Record readiness of the client's socket.
    pub(super) fn client_ready(&mut self, readable: bool, writable: bool, closed: bool) {
        self.c_readable |= readable;
        self.c_closed |= closed;
        if let ClientIo::Tls(tls) = &mut self.client {
            let socket = tls.get_mut();
            socket.closed = self.c_closed;
            socket.emptied &= !(readable || closed);
        }
        self.c_writable |= writable;
    }

    /// Run after a readiness event on either side. Returns false when the connection must
    /// be closed.
    pub(super) fn run(&mut self, registry: &Registry, pool: &mut Pool, now: Instant, plan: &Plan, scratch: &mut [u8]) -> bool {
        self.drive(registry, pool, now, plan, scratch).is_ok()
    }

    /// Timers, checked once a second. Returns false when the connection must be closed.
    pub(super) fn on_tick(&mut self, registry: &Registry, pool: &mut Pool, now: Instant, plan: &Plan, scratch: &mut [u8]) -> bool {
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
            State::Proxy(ex) => self.tick_exchange(ex, registry, pool, now, plan),
            State::Tunnel(ex) => {
                let idle = now - ex.last_up_io.max(ex.last_client_read);
                let limit = ex.timeouts.read;
                self.state = State::Tunnel(ex);
                let ended = self.tunnel_ended.is_some_and(|since| now - since >= self.opts.lingering_timeout);
                if idle >= limit || ended {
                    Err(())
                } else {
                    Ok(true)
                }
            }
            State::Linger { since, last } => {
                self.state = State::Linger { since, last };
                if now - since >= self.opts.lingering_time || now - last >= self.opts.lingering_timeout {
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
        result.is_ok() && self.drive(registry, pool, now, plan, scratch).is_ok()
    }

    fn tick_exchange(&mut self, mut ex: Box<Exchange>, registry: &Registry, pool: &mut Pool, now: Instant, plan: &Plan) -> Alive {
        if !ex.req_done && self.inbuf.is_empty() && now - ex.last_client_read >= self.opts.client_body_timeout {
            if ex.status == 0 {
                ex.status = 408;
            }
            return Err(());
        }
        let connecting = ex.connect_start.filter(|_| self.up.is_some_and(|id| pool.get(id).is_some_and(|u| !u.connected)));
        if connecting.is_some_and(|since| now - since >= ex.timeouts.connect) {
            return self.upstream_failed(ex, registry, pool, now, plan, Failure::Timeout);
        }
        // The backend is not slow while the client is what holds things up: it has not taken
        // what is here for it, or has not sent the rest of its request.
        let client_behind = self.client_backlog() >= HIGH_WATER;
        let client_sending = !ex.req_done && ex.out_pos == ex.out.len();
        if client_behind || client_sending {
            ex.last_up_io = now;
        }
        let waiting_up = self.up.is_some() && !matches!(ex.resp, RespBody::Done) && connecting.is_none();
        if waiting_up {
            let sending = ex.out_pos < ex.out.len();
            let limit = if sending { ex.timeouts.send } else { ex.timeouts.read };
            if now - ex.last_up_io >= limit {
                return self.upstream_failed(ex, registry, pool, now, plan, Failure::Timeout);
            }
        }
        self.state = State::Proxy(ex);
        Ok(true)
    }

    /// Whether the last run stopped with work left. No event will say so: the bytes are
    /// already here.
    pub(super) fn is_unfinished(&self) -> bool {
        self.unfinished
    }

    /// Move bytes until no step makes progress, or long enough for others to have a turn.
    fn drive(&mut self, registry: &Registry, pool: &mut Pool, now: Instant, plan: &Plan, scratch: &mut [u8]) -> Alive {
        self.unfinished = false;
        for _ in 0..64 {
            if self.untouched && !self.read_proxy_header(plan, scratch)? {
                return Ok(true);
            }
            if !self.sniff(registry, plan, scratch)? {
                return Ok(true);
            }
            let mut progress = self.read_client(now, scratch)?;
            progress |= self.step(registry, pool, now, plan, scratch)?;
            progress |= self.write_client(now)?;
            if !progress {
                return Ok(true);
            }
        }
        self.unfinished = true;
        Ok(true)
    }

    /// Take the PROXY header off the connection, if there has to be one, and nothing after it.
    /// `Ok(false)` while waiting for more of it, `Err` when there is something else.
    fn read_proxy_header(&mut self, plan: &Plan, scratch: &mut [u8]) -> Alive {
        use super::proxy_protocol::{parse, Parse, MAX};
        if !plan.real_ip.proxy_protocol {
            self.untouched = false;
            return Ok(true);
        }
        let (ClientIo::Plain(tcp) | ClientIo::Sniff(tcp)) = &mut self.client else {
            return Err(());
        };
        let n = match tcp.peek(&mut scratch[..MAX]) {
            Ok(0) => return Err(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {
                self.c_readable = false;
                return Ok(false);
            }
            Err(_) => return Err(()),
        };
        match parse(&scratch[..n]) {
            // Peeked bytes stay queued, so only new data brings a new readiness event.
            Parse::Incomplete => {
                self.c_readable = false;
                Ok(false)
            }
            Parse::Invalid => {
                log::debug!("{}: no PROXY header, which use-proxy-protocol asks for", self.peer);
                Err(())
            }
            Parse::Header { len, ends } => {
                tcp.read_exact(&mut scratch[..len]).map_err(|_| ())?;
                if let Some((client, asked)) = ends.filter(|_| plan.real_ip.trusts(self.peer.ip())) {
                    self.peer = super::net::canonical(client);
                    self.asked_port = Some(asked.port());
                }
                self.untouched = false;
                Ok(true)
            }
        }
    }

    /// TLS port: route on the ClientHello before any byte is consumed. `Ok(true)` when the
    /// connection is ready for TLS reads, `Ok(false)` while waiting for more of the
    /// ClientHello, `Err` when it was handed to the HTTP/2 service or failed.
    fn sniff(&mut self, registry: &Registry, plan: &Plan, scratch: &mut [u8]) -> Alive {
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
        let mut sni = None;
        let h2 = match parse(&buf[..n]) {
            // Peeked bytes stay queued, so only new data brings a new readiness event.
            Parse::Incomplete if n < buf.len() => {
                self.c_readable = false;
                return Ok(false);
            }
            Parse::Hello(hello) => {
                sni = hello.sni;
                hello.offers_h2
            }
            // Not TLS, or a ClientHello too large to wait for: the handshake rejects it.
            _ => false,
        };
        let ClientIo::Sniff(mut tcp) = std::mem::replace(&mut self.client, ClientIo::Gone) else {
            return Err(());
        };
        if let (true, Some(h2)) = (h2, &self.opts.h2) {
            let _ = registry.deregister(&mut tcp);
            use std::os::fd::{FromRawFd, IntoRawFd};
            // SAFETY: the descriptor comes from `tcp`, which gives up ownership here.
            let socket = unsafe { std::net::TcpStream::from_raw_fd(tcp.into_raw_fd()) };
            if !h2.send(crate::runtime::h2_handoff::Conn { socket, peer: self.peer, asked_port: self.asked_port, sni }) {
                log::warn!("HTTP/2 handoff is not running; closing the connection");
            }
            return Err(());
        }
        let Some(acceptors) = &self.opts.tls else {
            return Err(());
        };
        let acceptor = acceptors.pick(plan, sni.as_deref());
        let mut ssl = openssl::ssl::Ssl::new(acceptor.context()).map_err(|_| ())?;
        ssl.set_accept_state();
        let socket = Quiet { tcp, emptied: false, closed: self.c_closed };
        self.client = ClientIo::Tls(Box::new(openssl::ssl::SslStream::new(ssl, socket).map_err(|_| ())?));
        self.c_readable = true;
        Ok(true)
    }

    fn read_client(&mut self, now: Instant, scratch: &mut [u8]) -> Alive {
        if !self.c_readable || self.c_eof {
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
                Ok(0) if matches!(self.state, State::Tunnel(_)) => {
                    // What came before is still to be delivered.
                    self.c_eof = true;
                    return Ok(true);
                }
                Ok(0) => return Err(()),
                Ok(n) => {
                    self.inbuf.extend_from_slice(&scratch[..n]);
                    progress = true;
                    if n < scratch.len() && !self.c_closed && !self.client.is_tls() {
                        // The socket is empty: asking it again would only say so. What comes
                        // next, the end included, raises an event of its own (epoll(7)).
                        self.c_readable = false;
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.c_readable = false;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) if matches!(self.state, State::Tunnel(_)) => {
                    self.c_eof = true;
                    return Ok(true);
                }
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
    // Every request comes through this one call: do not leave inlining it to chance.
    #[inline(always)]
    fn step(&mut self, registry: &Registry, pool: &mut Pool, now: Instant, plan: &Plan, scratch: &mut [u8]) -> Alive {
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
                    return if self.unread { self.linger(now) } else { Err(()) };
                }
                self.finish_request(now);
                Ok(true)
            }
            State::Linger { since, last } => self.step_linger(since, last, now, scratch),
            State::Proxy(ex) => self.step_exchange(ex, registry, pool, now, plan, scratch),
            State::Tunnel(ex) => self.step_tunnel(ex, pool, now, scratch),
            State::Taken => unreachable!("state left taken"),
        }
    }

    fn linger(&mut self, now: Instant) -> Alive {
        self.client.finish_writing();
        self.inbuf = Vec::new();
        self.state = State::Linger { since: now, last: now };
        Ok(true)
    }

    fn step_linger(&mut self, since: Instant, mut last: Instant, now: Instant, scratch: &mut [u8]) -> Alive {
        let mut progress = false;
        if self.c_readable {
            match self.client.read(scratch) {
                Ok(0) => return Err(()),
                Ok(_) => {
                    last = now;
                    progress = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.c_readable = false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => progress = true,
                Err(_) => return Err(()),
            }
        }
        self.state = State::Linger { since, last };
        Ok(progress)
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
                metrics::unmatched().count(err.status());
                self.unread = true;
                self.local_reply(err.status(), body, &[], true, now);
                return Ok(true);
            }
            Ok(None) => return Ok(false),
            Ok(Some(head)) => head,
        };
        let last_allowed = self.requests + 1 >= self.opts.keepalive_requests || self.opts.drain.started();
        let client_close = !head.keep_alive || last_allowed;
        let has_body = head.body != BodyKind::None;
        let head_len = head.head_len;
        let version = head.version;
        let body = head.body;
        let expect = head.expect_continue && version == 1 && has_body;
        let head_method = head.method.eq_ignore_ascii_case("HEAD");
        let upgrade = head.upgrade;
        let idempotent = matches!(head.method, "GET" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "TRACE");
        let via = plan::Via { peer: self.peer.ip(), tls: self.client.is_tls(), port: self.asked_port };
        if let (true, None, ClientIo::Tls(tls)) = (plan.asks_for_certificates, &self.cert, &self.client) {
            self.cert = Some(Box::new(ClientCert::of(tls.ssl())));
        }
        let action = dispatch(plan, &head, via, self.cert.as_deref(), self.local_ip, self.opts.handoff.is_some());
        drop(head);
        self.inbuf.drain(..head_len);
        let target = match action {
            Action::Reply { status, body, extra } => {
                // The body was not read; closing keeps the stream in sync.
                // After a refused certificate too: the client can only send another with a new
                // connection.
                let close = client_close || has_body || matches!(status, 400 | 421);
                if close {
                    self.inbuf.clear();
                }
                self.unread = has_body;
                self.local_reply(status, body, &extra, close, now);
                return Ok(true);
            }
            Action::Proxy(target) => target,
            Action::Handoff { head, timeouts, body_limit, head_limit, metrics, limit } => {
                if self.opts.handoff.is_none() {
                    metrics.count(502);
                    self.unread = has_body;
                    self.local_reply(502, "upstream protocol is not http\n", &[], true, now);
                    return Ok(true);
                }
                ProxyTarget {
                    addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                    head,
                    response_headers: Vec::new(),
                    limit,
                    inflight: None,
                    metrics,
                    timeouts,
                    next_upstream: NextUpstream::never(),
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
        let next_upstream = target.next_upstream;
        let repeatable = idempotent || next_upstream.non_idempotent;
        let head_len_out = target.head.len();
        let ex = Exchange {
            peer,
            reused: false,
            fresh: false,
            connect_start: None,
            out: target.head,
            out_pos: 0,
            head_len: head_len_out,
            replayable: true,
            sent: false,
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
            up_reset: false,
            write_failed: false,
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
            metrics: target.metrics,
            arrived: self.head_started.unwrap_or(now),
            sent_at: None,
            header_took: None,
            status: 0,
            bytes_out: 0,
            last_client_read: now,
            last_up_io: now,
        };
        self.state = State::Proxy(Box::new(ex));
        Ok(true)
    }

    fn step_exchange(
        &mut self,
        mut ex: Box<Exchange>,
        registry: &Registry,
        pool: &mut Pool,
        now: Instant,
        plan: &Plan,
        scratch: &mut [u8],
    ) -> Alive {
        let mut progress = match self.move_request_body(&mut ex) {
            Ok(p) => p,
            Err(status) => {
                self.drop_upstream(pool);
                return self.fail(ex, status);
            }
        };
        // Once the response is complete the connection is gone for good, even while the client
        // is still being sent the rest: taking another would write this request's leftovers to it.
        let finished = matches!(ex.resp, RespBody::Done);
        if self.up.is_none() && !finished && (ex.req_done || ex.request_buffer_full()) {
            if self.connect(&mut ex, registry, pool, now).is_err() {
                return self.upstream_failed(ex, registry, pool, now, plan, Failure::Error);
            }
            progress = true;
        }
        if let Some(id) = self.up {
            let io = self
                .finish_connect(&mut ex, pool, id)
                .map(|p| match self.write_upstream(&mut ex, pool, id, now) {
                    Ok(wrote) => p | wrote,
                    // It may have answered before it stopped reading: look before giving up.
                    Err(()) => {
                        ex.write_failed = true;
                        true
                    }
                })
                .and_then(|p| Ok(p | self.read_upstream(&mut ex, pool, id, now, scratch)?));
            match io {
                Ok(p) => progress |= p,
                Err(()) => return self.upstream_failed(ex, registry, pool, now, plan, Failure::Error),
            }
        }
        match self.relay_response(&mut ex, now) {
            Ok(RespStep::Continue(p)) => progress |= p,
            Ok(RespStep::Upgrade) => {
                self.state = State::Tunnel(ex);
                return Ok(true);
            }
            Ok(RespStep::Elsewhere) => {
                let Some(next) = ex.next_endpoint(plan) else {
                    // Nobody is left to ask, so this answer it is.
                    ex.next_upstream.accept_any_status();
                    self.state = State::Proxy(ex);
                    return Ok(true);
                };
                self.leave_upstream(&mut ex, pool);
                return self.go_to(next, ex, registry, pool, now, plan);
            }
            Err(_) if ex.started => return Err(()),
            Err(why) => return self.upstream_failed(ex, registry, pool, now, plan, why),
        }
        if matches!(ex.resp, RespBody::Done) {
            self.release_upstream(&mut ex, pool, now);
            if !ex.req_done {
                // The rest of the request body was never read: the stream cannot be resynced.
                ex.client_close = true;
            }
            if self.client_backlog() == 0 {
                let (close, unread) = (ex.client_close, !ex.req_done);
                drop(ex);
                if close {
                    return if unread { self.linger(now) } else { Err(()) };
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
        while !ex.req_done && !self.inbuf.is_empty() && !ex.request_buffer_full() {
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

    fn connect(&mut self, ex: &mut Exchange, registry: &Registry, pool: &mut Pool, now: Instant) -> Result<(), ()> {
        ex.last_up_io = now;
        ex.sent_at.get_or_insert(now);
        if let Peer::Tcp(addr) = ex.peer {
            ex.tried.push(addr);
        }
        if !ex.fresh {
            if let Some(id) = pool.take(ex.peer, self.slot) {
                self.up = Some(id);
                ex.reused = true;
                ex.connect_start = None;
                return Ok(());
            }
        }
        let id = pool.connect(registry, ex.peer, self.opts.handoff.as_deref(), self.slot, now).map_err(|_| ())?;
        self.up = Some(id);
        ex.reused = false;
        ex.connect_start = Some(now);
        Ok(())
    }

    fn finish_connect(&mut self, ex: &mut Exchange, pool: &mut Pool, id: usize) -> Alive {
        let up = pool.get(id).ok_or(())?;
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

    fn write_upstream(&mut self, ex: &mut Exchange, pool: &mut Pool, id: usize, now: Instant) -> Alive {
        let up = pool.get(id).ok_or(())?;
        if !up.connected || ex.write_failed {
            return Ok(false);
        }
        let mut progress = false;
        while up.writable && ex.out_pos < ex.out.len() {
            match up.stream.write(&ex.out[ex.out_pos..]) {
                Ok(0) => return Err(()),
                Ok(n) => {
                    ex.sent = true;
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

    fn read_upstream(&mut self, ex: &mut Exchange, pool: &mut Pool, id: usize, now: Instant, scratch: &mut [u8]) -> Alive {
        let backlog = self.client_backlog();
        let up = pool.get(id).ok_or(())?;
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
                // Bytes before any of the request was sent answer somebody else's.
                Ok(_) if ex.replayable && ex.out_pos == 0 => return Err(()),
                Ok(n) => {
                    ex.resp_in.extend_from_slice(&scratch[..n]);
                    ex.last_up_io = now;
                    progress = true;
                    if n < scratch.len() && !up.closed {
                        // As in `read_client`.
                        up.readable = false;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => up.readable = false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // What was read before this may be a whole answer.
                Err(_) => {
                    ex.up_eof = true;
                    ex.up_reset = true;
                    progress = true;
                    break;
                }
            }
        }
        Ok(progress)
    }

    /// Parse the response head and move body bytes to the client buffer.
    fn relay_response(&mut self, ex: &mut Exchange, now: Instant) -> Result<RespStep, Failure> {
        let mut progress = false;
        while matches!(ex.resp, RespBody::Head) {
            let method = if ex.head_method { "HEAD" } else { "GET" };
            let parsed = parse_response(&ex.resp_in, method, ex.head_limit).map_err(|_| Failure::Nonsense)?;
            let Some(rh) = parsed else {
                if ex.up_eof {
                    // Closed before a response head: a connection error.
                    return Err(Failure::Error);
                }
                return Ok(RespStep::Continue(progress));
            };
            let (head_len, status) = (rh.head_len, rh.status);
            if ex.next_upstream.status(status) && ex.may_be_resent() {
                return Ok(RespStep::Elsewhere);
            }
            if (100..200).contains(&rh.status) && rh.status != 101 {
                ex.resp_in.drain(..head_len);
                progress = true;
                continue;
            }
            if rh.status == 101 {
                if !ex.upgrade {
                    return Err(Failure::Nonsense);
                }
                let head = client_head(ex, &rh, HeadFraming::Upgrade);
                drop(rh);
                ex.answered(status, now);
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
            // The answer has overtaken the upload, and may well be over before it: the client
            // must not count on this connection for its next request.
            ex.client_close |= !ex.req_done;
            ex.resp_keep_alive = rh.keep_alive;
            let head = client_head(ex, &rh, framing);
            drop(rh);
            ex.answered(status, now);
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
                    ex.bytes_out += take as u64;
                    ex.resp_in.drain(..take);
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        ex.resp = RespBody::Done;
                    }
                }
                RespBody::Chunked(decoder) => {
                    let (used, chunk) = decoder.feed(&ex.resp_in).map_err(|_| Failure::Nonsense)?;
                    if let Chunk::Data(data) = &chunk {
                        ex.bytes_out += data.len() as u64;
                    }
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
                    ex.bytes_out += ex.resp_in.len() as u64;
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
                // Reset, or closed on a request it had not read: there is no telling whether
                // this is all. Passed on without the mark that says so.
                RespBody::Close if ex.up_reset || ex.write_failed => {
                    ex.resp = RespBody::Done;
                    ex.resp_keep_alive = false;
                    ex.client_close = true;
                    progress = true;
                }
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

    /// Give the backend connection to the pool when the exchange left it clean, else close it.
    /// The next request on it may be another client's, so anything unfinished counts: a
    /// request body not fully sent would swallow that request, and leftover response bytes
    /// would answer it. HEAD is excluded because some backends send the body anyway, after
    /// the head that ended the exchange.
    fn release_upstream(&mut self, ex: &mut Exchange, pool: &mut Pool, now: Instant) {
        let Some(id) = self.up.take() else {
            return;
        };
        let sent = ex.req_done && ex.out_pos == ex.out.len();
        let received = !ex.up_eof && ex.resp_in.is_empty();
        if sent && received && ex.resp_keep_alive && !ex.head_method && !ex.close_upstream {
            pool.give_back(id, now);
        } else {
            pool.close(id);
        }
    }

    fn drop_upstream(&mut self, pool: &mut Pool) {
        if let Some(id) = self.up.take() {
            pool.close(id);
        }
    }

    /// The upstream could not be reached, broke, or timed out before the response started.
    /// Replays on a fresh connection when a cached one was stale, then tries the next
    /// endpoint as `proxy-next-upstream` allows, then answers 502 or 504.
    fn upstream_failed(
        &mut self,
        mut ex: Box<Exchange>,
        registry: &Registry,
        pool: &mut Pool,
        now: Instant,
        plan: &Plan,
        why: Failure,
    ) -> Alive {
        if ex.started {
            return Err(());
        }
        // The upstream may have acted on a request it was sent before it closed, so once any
        // byte is out only a repeatable request is replayed (as nginx's non_idempotent rule).
        let stale = why == Failure::Error && ex.reused && ex.replayable && ex.resp_in.is_empty() && (ex.repeatable || !ex.sent);
        self.leave_upstream(&mut ex, pool);
        if stale {
            // A pooled connection the upstream had already closed: replay once on a fresh one.
            ex.fresh = true;
            if let Peer::Tcp(addr) = ex.peer {
                ex.tried.retain(|a| *a != addr);
            }
            return match self.connect(&mut ex, registry, pool, now) {
                Ok(()) => {
                    self.state = State::Proxy(ex);
                    Ok(true)
                }
                Err(()) => self.upstream_failed(ex, registry, pool, now, plan, Failure::Error),
            };
        }
        let status = if why == Failure::Timeout { 504 } else { 502 };
        if why == Failure::Timeout { &metrics::UPSTREAM_TIMEOUTS } else { &metrics::UPSTREAM_ERRORS }.inc();
        if why != Failure::Nonsense {
            ex.note_failure(plan);
        }
        let reason_ok = match why {
            Failure::Error => ex.next_upstream.error,
            Failure::Timeout => ex.next_upstream.timeout,
            Failure::Nonsense => ex.next_upstream.invalid_header,
        };
        // Asked only if it is wanted: choosing an endpoint takes its turn.
        let next = if reason_ok && ex.may_be_resent() { ex.next_endpoint(plan) } else { None };
        match next {
            Some(next) => self.go_to(next, ex, registry, pool, now, plan),
            None => self.fail(ex, status),
        }
    }

    /// Give up the connection to this endpoint and what came over it, to send the request again.
    fn leave_upstream(&mut self, ex: &mut Exchange, pool: &mut Pool) {
        self.drop_upstream(pool);
        ex.out_pos = 0;
        ex.up_eof = false;
        ex.up_reset = false;
        ex.write_failed = false;
        ex.resp_in.clear();
        ex.reused = false;
        ex.connect_start = None;
    }

    /// Send the request to another endpoint.
    fn go_to(
        &mut self,
        (next, inflight): (SocketAddr, Option<InFlight>),
        mut ex: Box<Exchange>,
        registry: &Registry,
        pool: &mut Pool,
        now: Instant,
        plan: &Plan,
    ) -> Alive {
        metrics::UPSTREAM_RETRIES.inc();
        ex.peer = Peer::Tcp(next);
        ex.inflight = inflight;
        match self.connect(&mut ex, registry, pool, now) {
            Ok(()) => {
                self.state = State::Proxy(ex);
                Ok(true)
            }
            Err(()) => self.upstream_failed(ex, registry, pool, now, plan, Failure::Error),
        }
    }

    /// Answer with an error and close, or just close when the response already started.
    fn fail(&mut self, mut ex: Box<Exchange>, status: u16) -> Alive {
        if ex.started {
            return Err(());
        }
        ex.status = status;
        // CORS and HSTS headers, but no cookie for an endpoint that did not answer.
        let mut extra = std::mem::take(&mut ex.response_headers);
        extra.retain(|(name, _)| *name != "set-cookie");
        self.unread = !ex.req_done;
        drop(ex);
        self.inbuf.clear();
        let body = match status {
            413 => "payload too large\n",
            504 => "gateway timeout\n",
            400 => "bad request\n",
            _ => "bad gateway\n",
        };
        self.local_reply(status, body, &extra, true, Instant::now());
        Ok(true)
    }

    fn step_tunnel(&mut self, mut ex: Box<Exchange>, pool: &mut Pool, now: Instant, scratch: &mut [u8]) -> Alive {
        let Some(id) = self.up else {
            return Err(());
        };
        let mut progress = false;
        if !self.inbuf.is_empty() {
            ex.out.extend_from_slice(&self.inbuf);
            self.inbuf.clear();
            progress = true;
        }
        match self.write_upstream(&mut ex, pool, id, now) {
            Ok(p) => progress |= p,
            // It takes no more, but its last words may be here.
            Err(()) => ex.write_failed = true,
        }
        let backlog = self.client_backlog();
        let up = pool.get(id).ok_or(())?;
        if self.c_eof && self.tunnel_ended.is_none() && (ex.write_failed || ex.out_pos == ex.out.len()) {
            up.stream.finish_writing();
            self.tunnel_ended = Some(now);
        }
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
            // The client may still be talking.
            self.unread = true;
            self.state = State::Local { close: true };
            return Ok(true);
        }
        self.state = State::Tunnel(ex);
        Ok(progress)
    }
}

enum RespStep {
    Continue(bool),
    /// The answer's status is a reason to ask another endpoint.
    Elsewhere,
    Upgrade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// Connect refused or reset, or the upstream closed before a response head.
    Error,
    /// `proxy-connect-timeout`, `proxy-send-timeout` or `proxy-read-timeout` before a response head.
    Timeout,
    /// What came is no response head.
    Nonsense,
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

fn push_length(out: &mut Vec<u8>, length: u64) {
    let mut digits = [0; 20];
    let (mut at, mut left) = (digits.len(), length);
    loop {
        at -= 1;
        digits[at] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(&digits[at..]);
    out.extend_from_slice(b"\r\n");
}

/// The response head the client sees: upstream end-to-end headers, the route's
/// response headers, and framing and `Connection` written by the proxy.
fn client_head(ex: &Exchange, rh: &ResponseHead<'_>, framing: HeadFraming) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    // Written by hand: every answer has one.
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend([rh.status / 100 % 10, rh.status / 10 % 10, rh.status % 10].map(|digit| b'0' + digit as u8));
    out.push(b' ');
    out.extend_from_slice(rh.reason.as_bytes());
    out.extend_from_slice(b"\r\n");
    let push = |out: &mut Vec<u8>, name: &str, value: &[u8]| {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    };
    // Ours replace the backend's: two CORS answers are as good as none to a browser.
    let replaced =
        |name: &str| !plan::adds_to_upstream(name) && ex.response_headers.iter().any(|(ours, _)| ours.eq_ignore_ascii_case(name));
    for (name, value) in rh.headers.iter().filter(|(name, _)| !replaced(name)) {
        push(&mut out, name, value);
    }
    for (name, value) in &ex.response_headers {
        push(&mut out, name, value.as_bytes());
    }
    match framing {
        HeadFraming::NoBody => {
            if let Some(n) = rh.content_length.filter(|_| rh.status != 204 && rh.status >= 200) {
                push_length(&mut out, n);
            }
        }
        HeadFraming::Length(n) => push_length(&mut out, n),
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

#[cfg(test)]
mod length_tests {
    #[test]
    fn lengths_are_written_as_they_are() {
        for n in [0, 7, 10, 99, 100, 65_536, u64::MAX] {
            let mut out = Vec::new();
            super::push_length(&mut out, n);
            assert_eq!(out, format!("Content-Length: {n}\r\n").as_bytes());
        }
    }
}
