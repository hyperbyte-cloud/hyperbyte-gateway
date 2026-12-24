//! Connections to backends, owned by the worker and shared by its clients.
//!
//! A client borrows a connection for one exchange and gives it back when the exchange left
//! it clean, so a new client finds a warm one. Every connection keeps the epoll token it
//! was registered with; `owner` says which client its events are for, so changing hands
//! costs no system call.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::{Interest, Registry, Token};
use slab::Slab;

use crate::metrics::WorkerStats;

/// ingress-nginx `upstream-keepalive-connections`: idle connections kept per worker.
const MAX_IDLE: usize = 320;
/// ingress-nginx `upstream-keepalive-requests` and `upstream-keepalive-timeout`.
const MAX_REQUESTS: u32 = 10_000;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Marks the tokens of backend connections; the rest of the token is the pool key. Client
/// tokens are their slot in the worker's slab and never reach this bit.
const UPSTREAM_BIT: usize = 1 << (usize::BITS - 1);

/// The pool key in `token`, if it belongs to a backend connection.
pub(super) fn upstream_id(token: Token) -> Option<usize> {
    (token.0 & UPSTREAM_BIT != 0).then_some(token.0 & !UPSTREAM_BIT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Peer {
    Tcp(SocketAddr),
    /// The local Pingora listener.
    Handoff,
}

pub(super) enum Stream {
    Tcp(mio::net::TcpStream),
    Unix(mio::net::UnixStream),
}

impl Stream {
    pub(super) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            Stream::Unix(s) => s.read(buf),
        }
    }

    pub(super) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            Stream::Unix(s) => s.write(buf),
        }
    }

    /// Tell the backend nothing more will come, and keep reading.
    pub(super) fn finish_writing(&self) {
        let _ = match self {
            Stream::Tcp(s) => s.shutdown(std::net::Shutdown::Write),
            Stream::Unix(s) => s.shutdown(std::net::Shutdown::Write),
        };
    }

    fn register(&mut self, registry: &Registry, token: Token) -> io::Result<()> {
        let interest = Interest::READABLE | Interest::WRITABLE;
        match self {
            Stream::Tcp(s) => registry.register(s, token, interest),
            Stream::Unix(s) => registry.register(s, token, interest),
        }
    }

    /// `None` while the non-blocking connect is still in progress.
    pub(super) fn connect_result(&self) -> Option<io::Result<()>> {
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

    /// Whether an idle connection is open and silent, asked of the kernel: the event that
    /// says otherwise may still be waiting behind the one being handled. Bytes nobody asked
    /// for would otherwise become the next client's response.
    fn is_quiet(&self) -> bool {
        let sock = match self {
            Stream::Tcp(s) => socket2::SockRef::from(s),
            Stream::Unix(s) => socket2::SockRef::from(s),
        };
        matches!(sock.peek(&mut [std::mem::MaybeUninit::uninit()]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }
}

pub(super) struct Upstream {
    peer: Peer,
    pub(super) stream: Stream,
    pub(super) connected: bool,
    pub(super) readable: bool,
    /// The kernel has said that it closed or broke: only reading on shows how.
    pub(super) closed: bool,
    pub(super) writable: bool,
    /// Slot of the client using it; `None` while idle in the pool.
    owner: Option<usize>,
    requests: u32,
    idle_since: Instant,
}

#[derive(Default)]
pub(super) struct Pool {
    conns: Slab<Upstream>,
    /// Idle connections by peer, the most recently used last.
    idle: HashMap<Peer, Vec<usize>>,
    idle_count: usize,
    stats: Arc<WorkerStats>,
}

impl Pool {
    pub(super) fn new(stats: Arc<WorkerStats>) -> Self {
        Self { stats, ..Self::default() }
    }

    /// Publish how many connections there are, of the worker's `clients` and to backends.
    pub(super) fn publish(&self, clients: usize) {
        self.stats.clients.store(clients as u64, Relaxed);
        self.stats.upstreams.store(self.conns.len() as u64, Relaxed);
        self.stats.upstreams_idle.store(self.idle_count as u64, Relaxed);
    }

    pub(super) fn get(&mut self, id: usize) -> Option<&mut Upstream> {
        self.conns.get_mut(id)
    }

    /// Lend `owner` an idle connection to `peer`: the most recently used, so a quiet period
    /// lets the others expire.
    pub(super) fn take(&mut self, peer: Peer, owner: usize) -> Option<usize> {
        while let Some(id) = self.idle.get_mut(&peer).and_then(Vec::pop) {
            self.idle_count -= 1;
            let up = &mut self.conns[id];
            if up.stream.is_quiet() {
                up.owner = Some(owner);
                self.stats.upstream_reused.fetch_add(1, Relaxed);
                return Some(id);
            }
            self.conns.remove(id);
        }
        None
    }

    /// Start a new connection to `peer` for `owner`. `handoff` is the path of the local
    /// Pingora listener.
    pub(super) fn connect(
        &mut self,
        registry: &Registry,
        peer: Peer,
        handoff: Option<&Path>,
        owner: usize,
        now: Instant,
    ) -> io::Result<usize> {
        let mut stream = match peer {
            Peer::Tcp(addr) => {
                let stream = mio::net::TcpStream::connect(addr)?;
                let _ = stream.set_nodelay(true);
                Stream::Tcp(stream)
            }
            Peer::Handoff => Stream::Unix(mio::net::UnixStream::connect(handoff.ok_or(io::ErrorKind::NotFound)?)?),
        };
        let entry = self.conns.vacant_entry();
        let id = entry.key();
        stream.register(registry, Token(UPSTREAM_BIT | id))?;
        entry.insert(Upstream {
            peer,
            stream,
            connected: false,
            readable: false,
            closed: false,
            writable: false,
            owner: Some(owner),
            requests: 0,
            idle_since: now,
        });
        self.stats.upstream_new.fetch_add(1, Relaxed);
        Ok(id)
    }

    /// Keep `id` for the next request. The caller has checked that the exchange left it
    /// clean: whole request sent, whole response read, nothing more.
    pub(super) fn give_back(&mut self, id: usize, now: Instant) {
        let Some(up) = self.conns.get_mut(id) else {
            return;
        };
        up.requests += 1;
        if up.requests >= MAX_REQUESTS {
            self.conns.remove(id);
            return;
        }
        up.owner = None;
        up.idle_since = now;
        self.idle.entry(up.peer).or_default().push(id);
        self.idle_count += 1;
        if self.idle_count > MAX_IDLE {
            // Each list is ordered, so the oldest connection is at the front of one of them.
            let oldest = self.idle.values().filter_map(|ids| ids.first().copied()).min_by_key(|id| self.conns[*id].idle_since);
            if let Some(oldest) = oldest {
                self.close(oldest);
            }
        }
    }

    pub(super) fn close(&mut self, id: usize) {
        let Some(up) = self.conns.try_remove(id) else {
            return;
        };
        if up.owner.is_some() {
            return;
        }
        if let Some(ids) = self.idle.get_mut(&up.peer) {
            if let Some(at) = ids.iter().position(|other| *other == id) {
                ids.remove(at);
                self.idle_count -= 1;
            }
        }
    }

    /// Record readiness. Returns the client to run, if one is using the connection.
    pub(super) fn on_event(&mut self, id: usize, readable: bool, writable: bool, closed: bool) -> Option<usize> {
        let up = self.conns.get_mut(id)?;
        up.readable |= readable;
        up.writable |= writable;
        up.closed |= closed;
        if up.owner.is_none() && readable {
            // An idle connection only becomes readable when it closes or misbehaves.
            self.close(id);
            return None;
        }
        self.conns[id].owner
    }

    /// Close what has been idle too long.
    pub(super) fn expire(&mut self, now: Instant) {
        let Pool { conns, idle, idle_count, .. } = self;
        idle.retain(|_, ids| {
            let expired = ids.iter().take_while(|id| now.saturating_duration_since(conns[**id].idle_since) >= IDLE_TIMEOUT).count();
            for id in ids.drain(..expired) {
                conns.remove(id);
            }
            *idle_count -= expired;
            !ids.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Backend {
        listener: std::net::TcpListener,
        poll: mio::Poll,
        accepted: Vec<std::net::TcpStream>,
    }

    impl Backend {
        fn start() -> Self {
            Self { listener: std::net::TcpListener::bind("127.0.0.1:0").unwrap(), poll: mio::Poll::new().unwrap(), accepted: Vec::new() }
        }

        fn peer(&self) -> Peer {
            Peer::Tcp(self.listener.local_addr().unwrap())
        }

        fn connect(&mut self, pool: &mut Pool, now: Instant) -> usize {
            let id = pool.connect(self.poll.registry(), self.peer(), None, 7, now).unwrap();
            self.accepted.push(self.listener.accept().unwrap().0);
            id
        }
    }

    #[test]
    fn idle_connections_are_bounded_and_expire() {
        let (mut backend, mut pool, start) = (Backend::start(), Pool::default(), Instant::now());
        let ids: Vec<usize> = (0..=MAX_IDLE).map(|_| backend.connect(&mut pool, start)).collect();
        for (i, id) in ids.iter().enumerate() {
            pool.give_back(*id, start + Duration::from_millis(i as u64));
        }
        assert_eq!((pool.idle_count, pool.conns.len()), (MAX_IDLE, MAX_IDLE));
        assert!(pool.get(ids[0]).is_none(), "the oldest made room");
        assert_eq!(pool.take(backend.peer(), 1), Some(ids[MAX_IDLE]), "the newest is lent first");
        pool.give_back(ids[MAX_IDLE], start + Duration::from_secs(30));
        pool.expire(start + Duration::from_secs(61));
        assert_eq!((pool.idle_count, pool.conns.len()), (1, 1), "only the one used at 30 s is left");
        pool.expire(start + Duration::from_secs(91));
        assert!(pool.idle.is_empty() && pool.conns.is_empty());
    }

    #[test]
    fn only_quiet_open_connections_are_lent() {
        let (mut backend, mut pool, now) = (Backend::start(), Pool::default(), Instant::now());
        let ids: Vec<usize> = (0..3).map(|_| backend.connect(&mut pool, now)).collect();
        for id in &ids {
            pool.give_back(*id, now);
        }
        backend.accepted[2].write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
        drop(backend.accepted.remove(1));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(pool.take(backend.peer(), 1), Some(ids[0]), "one talked, one closed");
        assert_eq!((pool.idle_count, pool.conns.len()), (0, 1));
        assert_eq!(pool.take(backend.peer(), 2), None, "in use: never lent twice");
    }

    #[test]
    fn events_go_to_the_current_owner() {
        let (mut backend, mut pool, now) = (Backend::start(), Pool::default(), Instant::now());
        let id = backend.connect(&mut pool, now);
        assert_eq!(upstream_id(Token(UPSTREAM_BIT | id)), Some(id));
        assert_eq!(upstream_id(Token(id)), None);
        assert_eq!(pool.on_event(id, false, true, false), Some(7));
        pool.give_back(id, now);
        assert_eq!(pool.on_event(id, false, true, false), None);
        assert_eq!(pool.take(backend.peer(), 9), Some(id));
        assert_eq!(pool.on_event(id, true, false, false), Some(9));
        pool.give_back(id, now);
        assert_eq!(pool.on_event(id, true, false, false), None);
        assert!(pool.get(id).is_none(), "readable while idle: closed");
        assert_eq!(pool.on_event(id, true, true, false), None, "a late event for a closed connection");
    }

    #[test]
    fn a_connection_retires_after_its_last_request() {
        let (mut backend, mut pool, now) = (Backend::start(), Pool::default(), Instant::now());
        let id = backend.connect(&mut pool, now);
        for _ in 1..MAX_REQUESTS {
            pool.give_back(id, now);
            assert_eq!(pool.take(backend.peer(), 1), Some(id));
        }
        pool.give_back(id, now);
        assert!(pool.conns.is_empty());
    }
}
