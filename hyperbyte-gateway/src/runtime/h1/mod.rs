//! Port-80 HTTP/1 engine: a `mio` event loop per worker thread.
//!
//! Each worker owns an SO_REUSEPORT listener and every connection accepted on it.
//! Framing, limits and timeouts follow nginx with ingress-nginx defaults.

mod client_hello;
mod conn;
pub(crate) mod dispatch;
mod event_loop;
pub mod framing;
pub(crate) mod net;
mod pool;
mod proxy_protocol;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;

use crate::plan::Plan;

/// Engine settings. `Default` is nginx with ingress-nginx's defaults.
#[derive(Clone)]
pub struct ServeOptions {
    /// Serve HTTPS (HTTP/1.1 over TLS) instead of cleartext HTTP/1.
    pub tls: Option<Arc<openssl::ssl::SslAcceptor>>,
    /// With `tls`: where connections whose ClientHello offers `h2` are handed over.
    /// Without it they are served HTTP/1.1.
    pub h2: Option<crate::runtime::h2_handoff::H2Sender>,
    /// Unix socket of the local Pingora listener for HTTPS and gRPC backends.
    pub handoff: Option<PathBuf>,
    /// `client_header_timeout`.
    pub client_header_timeout: Duration,
    /// `client_body_timeout`.
    pub client_body_timeout: Duration,
    /// ingress-nginx `keep-alive`.
    pub keepalive_timeout: Duration,
    /// `send_timeout`.
    pub send_timeout: Duration,
    /// ingress-nginx `keep-alive-requests`.
    pub keepalive_requests: u32,
    /// `lingering_timeout`: how long a client that was answered while still sending may be
    /// silent before its connection is closed.
    pub lingering_timeout: Duration,
    /// `lingering_time`: how long such a client is read in all.
    pub lingering_time: Duration,
    /// Tells the workers that the process is about to stop.
    pub drain: Arc<crate::runtime::Drain>,
}

impl std::fmt::Debug for ServeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeOptions")
            .field("tls", &self.tls.is_some())
            .field("h2", &self.h2.is_some())
            .field("handoff", &self.handoff)
            .field("client_header_timeout", &self.client_header_timeout)
            .field("client_body_timeout", &self.client_body_timeout)
            .field("keepalive_timeout", &self.keepalive_timeout)
            .field("send_timeout", &self.send_timeout)
            .field("keepalive_requests", &self.keepalive_requests)
            .finish()
    }
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            tls: None,
            h2: None,
            handoff: None,
            client_header_timeout: Duration::from_secs(60),
            client_body_timeout: Duration::from_secs(60),
            keepalive_timeout: Duration::from_secs(75),
            send_timeout: Duration::from_secs(60),
            keepalive_requests: 1000,
            lingering_timeout: Duration::from_secs(5),
            lingering_time: Duration::from_secs(30),
            drain: Arc::default(),
        }
    }
}

/// Serve cleartext HTTP/1 on `port` with `threads` workers and default options.
pub fn serve(plan: Arc<ArcSwap<Plan>>, port: u16, threads: usize) -> std::io::Result<()> {
    serve_with(plan, port, threads, ServeOptions::default())
}

pub fn serve_with(plan: Arc<ArcSwap<Plan>>, port: u16, threads: usize, opts: ServeOptions) -> std::io::Result<()> {
    let opts = Arc::new(opts);
    for i in 0..threads.max(1) {
        let plan = Arc::clone(&plan);
        let opts = Arc::clone(&opts);
        std::thread::Builder::new().name(format!("http-{i}")).spawn(move || {
            if let Err(err) = event_loop::run(&plan, port, &opts) {
                log::error!("http worker {i}: {err}");
            }
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn defaults_are_ingress_nginx_defaults() {
        let opts = super::ServeOptions::default();
        assert_eq!(opts.client_header_timeout.as_secs(), 60);
        assert_eq!(opts.client_body_timeout.as_secs(), 60);
        assert_eq!(opts.keepalive_timeout.as_secs(), 75);
        assert_eq!(opts.send_timeout.as_secs(), 60);
        assert_eq!(opts.keepalive_requests, 1000);
        assert!(opts.handoff.is_none());
    }
}
