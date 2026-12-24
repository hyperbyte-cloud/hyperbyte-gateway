//! Sockets: an SO_REUSEPORT listener per worker.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Socket, Type};

/// Listen on every IPv6 and IPv4 address; on IPv4 alone where the host has no IPv6.
/// IPv4 clients then appear as `::ffff:a.b.c.d`: see [`canonical`].
pub(super) fn listen_reuse(port: u16) -> std::io::Result<mio::net::TcpListener> {
    let dual = listen_on(Domain::IPV6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)));
    dual.or_else(|_| listen_on(Domain::IPV4, SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))))
}

fn listen_on(domain: Domain, addr: SocketAddr) -> std::io::Result<mio::net::TcpListener> {
    let socket = Socket::new(domain, Type::STREAM, None)?;
    if domain == Domain::IPV6 {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(mio::net::TcpListener::from_std(socket.into()))
}

/// An IPv4 client of an IPv6 socket under its own address, which allow lists, rate limits
/// and backends expect.
pub(crate) fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}
