use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use pingora::proxy::Session;
use pingora::upstreams::peer::HttpPeer;

use crate::plan::{BackendSet, HashKey, Protocol};

pub struct PeerChoice {
    pub index: usize,
    pub addr: SocketAddr,
}

pub fn choose_endpoint(
    set: &BackendSet,
    session: &Session,
    tried: &[SocketAddr],
    sticky: Option<SocketAddr>,
) -> Option<PeerChoice> {
    let key = hash_material(set, session);
    let index = set.select(key.as_deref(), tried, sticky)?;
    let addr = set.endpoints[index].addr;
    set.endpoints[index].inflight.fetch_add(1, Ordering::Relaxed);
    Some(PeerChoice { index, addr })
}

fn hash_material(set: &BackendSet, session: &Session) -> Option<Vec<u8>> {
    let key = match set.policy {
        crate::plan::LbPolicy::Hash(key) => key,
        _ => return None,
    };
    let req = session.req_header();
    let bytes = match key {
        HashKey::RequestUri => req.uri.to_string().into_bytes(),
        HashKey::Host => req
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .as_bytes()
            .to_vec(),
        HashKey::RemoteAddr => session
            .client_addr()
            .map(|a| a.to_string().into_bytes())
            .unwrap_or_default(),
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
        peer.options.set_http_version(2, 0);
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

/// Used by the compiler when it records a pingora [`pingora::lb::Backend`] alongside an address.
pub fn peer_label(addr: SocketAddr) -> String {
    let _ = crate::plan::pingora_backend(addr);
    addr.to_string()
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
