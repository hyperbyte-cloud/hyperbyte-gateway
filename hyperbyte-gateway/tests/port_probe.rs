//! The test harness's free-port check must not get in the way of the server that then
//! binds the port.
//!
//! Tests run in parallel threads and some spawn processes (`openssl` for certificates).
//! A spawned child holds a copy of every open descriptor until it calls exec, including
//! another thread's port check if it is open at that instant. When that check was a
//! listening socket, the child's copy took connections meant for the server (later
//! reset) and made the server's own bind fail with EADDRINUSE: tests failed at random.

mod support;

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};

/// A listener set up the way the fast engine sets up its own (`runtime/h1/net.rs`).
fn engine_style_listener(port: u16) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    socket.listen(1024)?;
    Ok(socket)
}

#[test]
fn an_inherited_copy_of_the_port_check_does_not_block_the_server() {
    let port = support::free_port();
    let probe = support::port_probe(port).expect("port is free");
    // What a process spawned at this instant would hold: a duplicate of the descriptor.
    let child_copy = probe.try_clone().unwrap();
    drop(probe);

    let server = engine_style_listener(port).expect("the server binds despite the inherited copy");
    server.set_nonblocking(true).unwrap();
    let _client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match server.accept() {
            Ok(_) => break,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Err(err) => panic!("the server never got the connection: {err}"),
        }
    }
    drop(child_copy);
}
