//! Clients and backends that stop early, answer early or fall behind.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use hyperbyte_gateway::plan::Plan;
use serde_json::json;

mod support;
use support::*;

/// A backend that runs `serve` on each connection once the request head is in, with what
/// came after the head.
fn backend(serve: impl Fn(TcpStream, Vec<u8>) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = std::sync::Arc::new(serve);
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let serve = std::sync::Arc::clone(&serve);
            thread::spawn(move || {
                let (mut got, mut buf) = (Vec::new(), [0; 4096]);
                loop {
                    if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        return serve(sock, got.split_off(end + 4));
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

fn plan(annotations: serde_json::Value, origin: SocketAddr) -> Plan {
    let annotations: serde_json::Map<String, serde_json::Value> =
        annotations.as_object().unwrap().iter().map(|(k, v)| (format!("nginx.ingress.kubernetes.io/{k}"), v.clone())).collect();
    plan_for_ingresses(
        json!([{
            "metadata": {"name": "a", "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}
        }]),
        origin,
    )
}

fn client(port: u16) -> TcpStream {
    let sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    sock
}

fn post(size: usize) -> Vec<u8> {
    format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {size}\r\n\r\n").into_bytes()
}

/// Whether the gateway still holds its end of `sock`.
fn held_open(sock: &TcpStream, peer: u16) -> bool {
    // FIN_WAIT2 while it reads on; no longer listed once it has closed.
    let us = sock.local_addr().unwrap().port();
    let held = |table: &str| {
        std::fs::read_to_string(table).unwrap_or_default().lines().skip(1).any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let port = |field: &str| field.rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok());
            // An inode of 0 means no process has the socket any more.
            port(fields[1]) == Some(peer) && port(fields[2]) == Some(us) && fields[9] != "0"
        })
    };
    held("/proc/net/tcp") || held("/proc/net/tcp6")
}

/// A client that asks for much and reads nothing holds a connection, a backend and memory.
#[test]
fn a_client_that_stops_reading_is_dropped() {
    let (told, heard) = mpsc::channel();
    let addr = backend(move |mut sock, _| {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n");
        while sock.write_all(&[b'x'; 65536]).is_ok() {}
        let _ = told.send(());
    });
    let options = hyperbyte_gateway::runtime::ServeOptions { send_timeout: Duration::from_secs(1), ..Default::default() };
    let mut sock = client(start_fast_with(plan(json!({}), addr), options));
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    heard.recv_timeout(Duration::from_secs(6)).expect("still held");
}

#[test]
fn a_backend_that_stops_reading_is_given_up() {
    let addr = backend(|sock, _| {
        thread::sleep(Duration::from_secs(10));
        drop(sock);
    });
    let port = start_fast(plan(json!({"proxy-body-size": "0", "proxy-send-timeout": "1", "proxy-read-timeout": "30"}), addr));
    let mut sock = client(port);
    sock.set_write_timeout(Some(Duration::from_millis(200))).unwrap();
    sock.write_all(&post(100_000_000)).unwrap();
    let started = std::time::Instant::now();
    // Until the sockets on the way are full.
    while sock.write_all(&[b'x'; 65536]).is_ok() {}
    let mut head = [0; 12];
    sock.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 504");
    assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
}

/// `proxy-read-timeout` ends a tunnel in which neither side has said anything for that long.
#[test]
fn an_idle_tunnel_ends_and_a_busy_one_does_not() {
    let addr = backend(|mut sock, _| {
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n").unwrap();
        while sock.read(&mut [0; 100]).is_ok_and(|n| n > 0) {}
    });
    let port = start_fast(plan(json!({"proxy-read-timeout": "2"}), addr));
    let mut sock = client(port);
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n").unwrap();
    sock.read_exact(&mut [0; 12]).unwrap();
    for _ in 0..10 {
        thread::sleep(Duration::from_millis(400));
        sock.write_all(b"still here").unwrap();
    }
    assert!(held_open(&sock, port), "4 s, but never 2 s of silence");
    let started = std::time::Instant::now();
    let _ = sock.read_to_end(&mut Vec::new());
    let took = started.elapsed();
    assert!(took > Duration::from_millis(1000) && took < Duration::from_secs(5), "{took:?}");
}
