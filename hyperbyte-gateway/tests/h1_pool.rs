//! Clients of one worker share backend connections. Whatever one exchange leaves behind
//! must never reach the next client.

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use support::*;

const WAIT: Duration = Duration::from_secs(5);

fn start(origin: SocketAddr) -> u16 {
    start_fast(hyperbyte_gateway::static_plan("a", "/", vec![origin], 443))
}

fn request(method: &str, path: &str) -> Vec<u8> {
    let body = if method == "POST" { "Content-Length: 2\r\n\r\nhi" } else { "\r\n" };
    format!("{method} {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{body}").into_bytes()
}

/// One new client, one request, the whole answer.
fn once(port: u16, method: &str, path: &str) -> String {
    text(&exchange(port, &request(method, path), WAIT))
}

/// The path in a request, sent back as the body.
fn echo(request: &[u8]) -> Vec<u8> {
    let head = String::from_utf8_lossy(request).into_owned();
    let path = head.split(' ').nth(1).unwrap_or("?").to_string();
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}", path.len()).into_bytes()
}

#[test]
fn clients_share_one_backend_connection() {
    let origin = RecordingOrigin::with_handler(|_, req, sock| sock.write_all(&echo(req)).is_ok());
    let port = start(origin.addr());
    for i in 0..50 {
        let resp = once(port, if i % 2 == 0 { "GET" } else { "POST" }, &format!("/{i}"));
        assert!(resp.ends_with(&format!("\r\n\r\n/{i}")), "{resp}");
    }
    assert_eq!(origin.connections(), 1);
}

#[test]
fn concurrent_clients_each_get_their_own_answer() {
    let origin = RecordingOrigin::with_handler(|i, req, sock| {
        thread::sleep(Duration::from_micros((i % 7) as u64 * 300));
        sock.write_all(&echo(req)).is_ok()
    });
    let port = start(origin.addr());
    let clients: Vec<_> = (0..32)
        .map(|c| {
            thread::spawn(move || {
                for i in 0..40 {
                    let resp = once(port, if i % 3 == 0 { "POST" } else { "GET" }, &format!("/{c}-{i}"));
                    assert!(resp.starts_with("HTTP/1.1 200") && resp.ends_with(&format!("\r\n\r\n/{c}-{i}")), "client {c}-{i}: {resp}");
                }
            })
        })
        .collect();
    for client in clients {
        client.join().unwrap();
    }
    assert!(origin.connections() <= 32, "{} connections for at most 32 requests at a time", origin.connections());
}

#[test]
fn extra_bytes_are_never_pooled() {
    for late in [false, true] {
        let origin = RecordingOrigin::with_handler(move |i, req, sock| {
            let mut out = echo(req);
            if i == 0 && !late {
                out.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npoison");
            }
            let ok = sock.write_all(&out).is_ok();
            if i == 0 && late {
                thread::sleep(Duration::from_millis(50));
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npoison");
            }
            ok
        });
        let port = start(origin.addr());
        assert!(once(port, "GET", "/first").ends_with("/first"));
        thread::sleep(Duration::from_millis(150));
        let second = once(port, "GET", "/second");
        assert!(second.ends_with("/second"), "late={late}: {second}");
        assert_eq!(origin.connections(), 2, "late={late}");
    }
}

#[test]
fn a_body_sent_for_head_reaches_nobody() {
    let origin = RecordingOrigin::with_handler(|_, req, sock| {
        let out = echo(req);
        if !req.starts_with(b"HEAD") {
            return sock.write_all(&out).is_ok();
        }
        let head = out.len() - 5;
        let _ = sock.write_all(&out[..head]);
        thread::sleep(Duration::from_millis(5));
        sock.write_all(&out[head..]).is_ok()
    });
    let port = start(origin.addr());
    for _ in 0..20 {
        assert!(once(port, "HEAD", "/head").starts_with("HTTP/1.1 200"));
        let next = once(port, "GET", "/after");
        assert!(next.starts_with("HTTP/1.1 200") && next.ends_with("/after"), "{next}");
    }
}

/// Answers a request 300 ms after its head arrives, reading none of the body until then,
/// and then counts in `swallowed` any request that turns up inside that body.
fn hasty_origin(swallowed: Arc<AtomicUsize>) -> SocketAddr {
    let listener = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    // Little room on this side, so an unread body backs up into the gateway.
    listener.set_recv_buffer_size(8 * 1024).unwrap();
    listener.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
    listener.listen(64).unwrap();
    let listener = TcpListener::from(listener);
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let swallowed = Arc::clone(&swallowed);
            thread::spawn(move || {
                let (mut seen, mut buf) = (Vec::new(), vec![0u8; 512]);
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let head_end = seen.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let head = String::from_utf8_lossy(&seen[..head_end]).to_lowercase();
                let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.parse::<usize>().unwrap());
                thread::sleep(Duration::from_millis(300));
                let _ = sock.write_all(&echo(&seen[..head_end]));
                thread::sleep(Duration::from_millis(300));
                let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = vec![0u8; 64 * 1024];
                while seen.len() < head_end + length {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let body = &seen[head_end..seen.len().min(head_end + length)];
                if body.iter().any(|b| *b != b'x') {
                    swallowed.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    addr
}

/// Bytes a connection to `origin` takes before a write would block.
fn room(origin: SocketAddr) -> usize {
    let mut sock = TcpStream::connect(origin).unwrap();
    sock.set_nodelay(true).unwrap();
    sock.set_nonblocking(true).unwrap();
    let (chunk, mut total, mut idle) = (vec![b'x'; 16 * 1024], 0, 0);
    while idle < 20 {
        match sock.write(&chunk) {
            Ok(n) => (total, idle) = (total + n, 0),
            Err(_) => {
                idle += 1;
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    total
}

#[test]
fn a_request_body_still_being_sent_keeps_its_connection_to_itself() {
    let swallowed = Arc::new(AtomicUsize::new(0));
    let origin = hasty_origin(Arc::clone(&swallowed));
    let mut plan = hyperbyte_gateway::static_plan("a", "/", vec![origin], 443);
    plan.body_limit = 64 << 20;
    let port = start_fast(plan);
    let room = room(origin);
    // Wanted: the gateway has read the whole body, but the last piece does not fit in the
    // kernel when the answer arrives. That takes a size within 64 KiB of what fits, which
    // varies, so sweep past it in smaller steps.
    let step = 32 * 1024;
    let uploads: Vec<_> = (room / 2 / step..room * 5 / 4 / step)
        .map(|i| {
            let size = i * step;
            thread::spawn(move || {
                let mut sock = connect(port);
                let _ = sock.write_all(format!("POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: {size}\r\n\r\n").as_bytes());
                let _ = sock.write_all(&vec![b'x'; size]);
                let _ = sock.read(&mut [0u8; 512]);
                for _ in 0..3 {
                    let next = once(port, "GET", "/victim");
                    assert!(next.ends_with("/victim"), "{next}");
                }
            })
        })
        .collect();
    for upload in uploads {
        upload.join().unwrap();
    }
    thread::sleep(Duration::from_millis(1500));
    assert_eq!(swallowed.load(Ordering::SeqCst), 0, "another client's request was written into an upload");
}

#[test]
fn an_abandoned_response_is_not_pooled() {
    let origin = RecordingOrigin::with_handler(|i, req, sock| {
        if i > 0 {
            return sock.write_all(&echo(req)).is_ok();
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf-");
        thread::sleep(Duration::from_millis(300));
        sock.write_all(b"other").is_ok()
    });
    let port = start(origin.addr());
    let mut sock = connect(port);
    sock.write_all(&request("GET", "/first")).unwrap();
    let mut some = [0u8; 256];
    let _ = sock.read(&mut some).unwrap();
    drop(sock);
    thread::sleep(Duration::from_millis(50));
    let second = once(port, "GET", "/second");
    assert!(second.ends_with("/second"), "{second}");
    assert_eq!(origin.connections(), 2);
}

#[test]
fn connections_the_backend_closed_are_not_used() {
    let origin = RecordingOrigin::with_handler(|_, req, sock| {
        let _ = sock.write_all(&echo(req));
        false
    });
    let port = start(origin.addr());
    for i in 0..60 {
        // A GET may race the close, because it can be sent again. A POST cannot, so it
        // waits until the close has arrived, as it would after a keep-alive timeout.
        let method = if i % 2 == 0 { "GET" } else { "POST" };
        if method == "POST" {
            thread::sleep(Duration::from_millis(30));
        }
        let resp = once(port, method, &format!("/{i}"));
        assert!(resp.starts_with("HTTP/1.1 200"), "{method} {i}: {resp}");
    }
}

#[test]
fn idle_clients_hold_no_backend_connection() {
    let origin = RecordingOrigin::with_handler(|_, req, sock| sock.write_all(&echo(req)).is_ok());
    let port = start(origin.addr());
    let mut clients = Vec::new();
    for i in 0..40 {
        let (mut sock, mut pending) = (connect(port), Vec::new());
        sock.write_all(format!("GET /{i} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes()).unwrap();
        assert_eq!(read_response(&mut sock, &mut pending).1, format!("/{i}").into_bytes());
        clients.push(sock);
    }
    assert_eq!(origin.connections(), 1, "40 clients connected, none mid-request");
}
