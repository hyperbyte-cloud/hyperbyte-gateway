use std::net::SocketAddr;
use std::time::Duration;

use pingora::proxy::Session;
use pingora::upstreams::peer::HttpPeer;

use crate::plan::{BackendSet, HashKey, InFlight, Protocol};

pub struct PeerChoice {
    pub addr: SocketAddr,
    pub inflight: Option<InFlight>,
}

/// `client` is the client's address without its port: the same client keeps its endpoint.
pub fn choose_endpoint(
    set: &BackendSet,
    session: &Session,
    host: &str,
    client: &str,
    tried: &[SocketAddr],
    sticky: Option<SocketAddr>,
) -> Option<PeerChoice> {
    let key = hash_material(set, session, host, client);
    let index = set.select(key.as_deref(), tried, sticky)?;
    Some(PeerChoice { addr: set.endpoints[index].addr, inflight: set.track(index) })
}

/// The same bytes as the HTTP/1 engine hashes, so both send a client to the same endpoint.
fn hash_material(set: &BackendSet, session: &Session, host: &str, client: &str) -> Option<Vec<u8>> {
    let key = match set.policy {
        crate::plan::LbPolicy::Hash(key) => key,
        _ => return None,
    };
    let uri = &session.req_header().uri;
    let bytes = match key {
        HashKey::RequestUri => uri.path_and_query().map_or("/", |pq| pq.as_str()).as_bytes().to_vec(),
        HashKey::Host => host.as_bytes().to_vec(),
        HashKey::RemoteAddr => client.as_bytes().to_vec(),
    };
    Some(bytes)
}

pub fn build_peer(
    addr: SocketAddr,
    protocol: Protocol,
    connect: Duration,
    read: Duration,
    send: Duration,
    verify: bool,
) -> pingora::Result<Box<HttpPeer>> {
    let sni = addr.ip().to_string();
    let mut peer = HttpPeer::new(addr, protocol.tls(), sni);
    peer.options.connection_timeout = Some(connect);
    peer.options.read_timeout = Some(read);
    peer.options.write_timeout = Some(send);
    peer.options.idle_timeout = Some(Duration::from_secs(60));
    // nginx `proxy_ssl_verify`: off unless the route sets `proxy-ssl-verify: on`.
    // In-cluster backends commonly serve self-signed certificates.
    peer.options.verify_cert = verify;
    peer.options.verify_hostname = verify;
    if protocol.h2() {
        // At least HTTP/2: without TLS there is no ALPN to settle it, and Pingora would
        // otherwise speak HTTP/1.1.
        peer.options.set_http_version(2, 2);
    }
    peer.group_key = worker_index();
    Ok(Box::new(peer))
}

/// A stable index for the current thread: upstream connections are pooled per worker
/// thread, so a reused connection is always registered with this thread's reactor.
fn worker_index() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    thread_local!(static INDEX: u64 = NEXT.fetch_add(1, Ordering::Relaxed));
    INDEX.with(|i| *i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(addr: SocketAddr) -> u64 {
        build_peer(addr, Protocol::Http, Duration::from_secs(1), Duration::from_secs(1), Duration::from_secs(1), false).unwrap().group_key
    }

    #[test]
    fn upstream_connections_are_pooled_per_worker_thread() {
        let addr: SocketAddr = "10.0.0.1:80".parse().unwrap();
        let here = group(addr);
        assert_eq!(here, group(addr), "one thread reuses its own connections");
        let other = std::thread::spawn(move || group(addr)).join().unwrap();
        assert_ne!(here, other, "another thread never takes a connection registered with this thread's reactor");
    }
}
