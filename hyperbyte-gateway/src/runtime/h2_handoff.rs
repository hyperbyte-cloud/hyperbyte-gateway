//! HTTP/2 connections that arrive at the fast engine's HTTPS listener.
//!
//! The fast engine reads the TLS ClientHello without consuming it. When the client offers
//! `h2`, the socket itself (not its bytes) is sent here: Pingora performs the TLS handshake
//! and serves HTTP/2, as if it had accepted the connection. Each connection is placed on
//! one of the service's per-thread runtimes and stays there, like an nginx worker.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::apps::HttpServerOptions;
use pingora::apps::ServerApp;
use pingora::protocols::l4::stream::{L4BufferSettings, Stream as L4Stream};
use pingora::protocols::tls::server::handshake_with_callback;
use pingora::protocols::{GetSocketDigest, SocketDigest, Stream};
use pingora::proxy::HttpProxy;
use pingora::server::configuration::ServerConf;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use pingora::tls::ssl::{AlpnError, SslAcceptor, SslMethod};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use crate::plan::Plan;
use crate::runtime::{Acceptors, AccessLog, Drain, DynamicCerts, IngressProxy};

/// Name of the service; also the name of its threads.
pub const SERVICE_NAME: &str = "HTTP/2 handoff";

/// A connection whose ClientHello was only looked at.
pub struct Conn {
    pub socket: std::net::TcpStream,
    pub peer: SocketAddr,
    /// The port a PROXY header says it connected to.
    pub asked_port: Option<u16>,
    pub sni: Option<String>,
}

/// Where the fast engine sends HTTP/2 connections.
#[derive(Clone, Debug)]
pub struct H2Sender(UnboundedSender<Conn>);

impl H2Sender {
    /// Hand over `conn`. False when the service has stopped (the socket is closed).
    pub fn send(&self, conn: Conn) -> bool {
        self.0.send(conn).is_ok()
    }
}

/// Serves the HTTP/2 connections the fast engine hands over.
pub struct H2Service {
    rx: Mutex<Option<UnboundedReceiver<Conn>>>,
    app: Arc<HttpProxy<IngressProxy>>,
    acceptors: Acceptors,
    certs: Arc<DynamicCerts>,
    drain: Arc<Drain>,
}

/// Pingora keeps idle HTTP/2 connections open for as long as the client does, unless told.
pub fn client_options(plan: &Plan) -> HttpServerOptions {
    let mut options = HttpServerOptions::default();
    options.h2_idle_timeout = Some(plan.client_idle_timeout);
    options
}

/// A connected sender and service.
pub fn h2_handoff(
    plan: Arc<ArcSwap<Plan>>,
    access: Option<AccessLog>,
    conf: &Arc<ServerConf>,
    drain: Arc<Drain>,
) -> anyhow::Result<(H2Sender, H2Service)> {
    let (tx, rx) = unbounded_channel();
    let mut app = pingora::proxy::http_proxy(conf, IngressProxy { plan: Arc::clone(&plan), access });
    app.server_options = Some(client_options(&plan.load()));
    let app = Arc::new(app);
    let acceptors = Acceptors::new(|| {
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
        b.set_alpn_select_callback(|_, offered| {
            pingora::tls::ssl::select_next_proto(b"\x02h2\x08http/1.1", offered).ok_or(AlpnError::NOACK)
        });
        Ok(b)
    })?;
    let service = H2Service { rx: Mutex::new(Some(rx)), app, acceptors, certs: Arc::new(DynamicCerts { plan }), drain };
    Ok((H2Sender(tx), service))
}

#[async_trait]
impl BackgroundService for H2Service {
    async fn start(&self, _: ShutdownWatch) {
        let Some(mut rx) = self.rx.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let handles = pingora_runtime::all_handles();
        let mut next = 0usize;
        // Keep taking connections until the process exits, even after SIGTERM: the fast
        // engine keeps accepting through the grace period, and Kubernetes keeps sending
        // new connections until the endpoint removal propagates. Sessions get the
        // shutdown signal and close gracefully.
        while let Some(conn) = rx.recv().await {
            let (app, certs) = (Arc::clone(&self.app), Arc::clone(&self.certs));
            let acceptor = Arc::clone(self.acceptors.pick(&certs.plan.load(), conn.sni.as_deref()));
            let peer = conn.peer;
            // A connection handed over after SIGTERM must not see the signal as new:
            // Pingora would send it GOAWAY at once. Marking it seen serves the connection
            // until the process exits, as the HTTP/1 engine does; connections from before
            // SIGTERM still get the change and close gracefully.
            let mut shutdown = self.drain.watch();
            shutdown.borrow_and_update();
            // The task registers the socket with the runtime it runs on, so every read
            // and write of this connection happens on that one thread.
            handles[next % handles.len()].spawn(async move {
                if let Err(err) = serve(app, acceptor, certs, conn, shutdown).await {
                    log::debug!("HTTP/2 handoff from {peer}: {err:#}");
                }
            });
            next = next.wrapping_add(1);
        }
    }
}

async fn serve(
    app: Arc<HttpProxy<IngressProxy>>,
    acceptor: Arc<SslAcceptor>,
    certs: Arc<DynamicCerts>,
    Conn { socket, peer, asked_port, sni: _ }: Conn,
    shutdown: ShutdownWatch,
) -> anyhow::Result<()> {
    let _open = crate::metrics::H2Connection::open();
    socket.set_nonblocking(true)?;
    let tcp = tokio::net::TcpStream::from_std(socket)?;
    let tcp_local = tcp.local_addr();
    let mut l4: L4Stream = tcp.into();
    // What Pingora's own listener does with a new connection.
    let digest = SocketDigest::from_raw_fd(l4.as_raw_fd());
    let _ = digest.peer_addr.set(Some(peer.into()));
    // Nothing asks for the listener's own port, so its place says which one a PROXY header
    // had; 0 for none.
    if let Ok(local) = tcp_local {
        let _ = digest.local_addr.set(Some(SocketAddr::new(local.ip(), asked_port.unwrap_or(0)).into()));
    }
    l4.set_socket_digest(digest);
    l4.set_buffer(L4BufferSettings::default());
    let _ = l4.set_nodelay();
    let tls = tokio::time::timeout(Duration::from_secs(60), handshake_with_callback(&acceptor, l4, certs.as_ref())).await??;
    let mut stream: Stream = Box::new(tls);
    while let Some(next) = app.process_new(stream, &shutdown).await {
        stream = next;
    }
    Ok(())
}
