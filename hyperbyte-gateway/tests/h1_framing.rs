//! End-to-end behavior of the port-80 HTTP/1 engine.

mod support;

use std::io::{Read, Write};
use std::thread;
use std::time::{Duration, Instant};

use hyperbyte_gateway::static_plan;
use support::*;

const WAIT: Duration = Duration::from_millis(500);

#[test]
fn proxies_simple_get() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_fast(static_plan("a", "/", vec![origin.addr()], 443));
    let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", WAIT));
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("ok"), "{resp}");
    assert!(origin.received_text().contains("X-Forwarded-For: 127.0.0.1"), "{}", origin.received_text());
}

#[test]
fn chunked_request_body_reaches_upstream() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_fast(static_plan("a", "/", vec![origin.addr()], 443));
    let resp = text(&exchange(port, b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", WAIT));
    let seen = origin.received_text();
    assert!(seen.contains("hello"), "upstream saw: {seen}");
    assert_eq!(seen.matches("HTTP/1.1\r\n").count(), 1, "upstream saw: {seen}");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
}

fn plain(origin: &RecordingOrigin) -> u16 {
    start_fast(static_plan("a", "/", vec![origin.addr()], 443))
}

#[test]
fn smuggled_request_after_te_cl_is_not_forwarded() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = plain(&origin);
    let resp = text(&exchange(
        port,
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        WAIT,
    ));
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    assert_eq!(resp.matches("HTTP/1.1 ").count(), 1, "{resp}");
    assert!(!origin.received_text().contains("smuggled"), "{}", origin.received_text());
}

#[test]
fn pipelined_requests_answer_in_order() {
    let origin = RecordingOrigin::with_handler(|_, req, sock| {
        let first = req.starts_with(b"GET /1 ");
        if first {
            thread::sleep(Duration::from_millis(200));
        }
        let body = if first { "1" } else { "2" };
        sock.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n{body}").as_bytes()).is_ok()
    });
    let port = plain(&origin);
    let mut sock = connect(port);
    sock.write_all(b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let mut pending = Vec::new();
    let (_, one) = read_response(&mut sock, &mut pending);
    let (_, two) = read_response(&mut sock, &mut pending);
    assert_eq!((one, two), (b"1".to_vec(), b"2".to_vec()));
}

#[test]
fn streams_close_delimited_response_without_buffering() {
    let origin = RecordingOrigin::with_handler(|_, _, sock| {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        let piece = [b'x'; 1024];
        for _ in 0..40 {
            if sock.write_all(&piece).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    });
    let port = plain(&origin);
    let mut sock = connect(port);
    let start = Instant::now();
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let mut got = Vec::new();
    let mut tmp = [0u8; 4096];
    while !got.windows(1024).any(|w| w.iter().all(|b| *b == b'x')) {
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&tmp[..n]);
    }
    assert!(start.elapsed() < Duration::from_millis(500), "first KiB took {:?}", start.elapsed());
    let head = text(&got);
    assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "nginx re-chunks for HTTP/1.1: {head}");
}

#[test]
fn chunked_response_is_relayed_and_connection_reused() {
    let origin =
        RecordingOrigin::start(vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n".to_vec()]);
    let port = plain(&origin);
    let mut sock = connect(port);
    let mut pending = Vec::new();
    for _ in 0..2 {
        sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        let (head, body) = read_response(&mut sock, &mut pending);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, b"abcde");
    }
    assert_eq!(origin.connections(), 1);
}

#[test]
fn client_abort_releases_limit_and_drops_upstream() {
    let origin = RecordingOrigin::with_handler(|i, _, sock| {
        if i == 0 {
            thread::sleep(Duration::from_secs(3));
        }
        sock.write_all(OK2).is_ok()
    });
    let path = serde_json::json!({"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    let plan = plan_for_ingresses(
        serde_json::json!([{
            "metadata": {"name": "app", "namespace": "shop",
                "annotations": {"nginx.ingress.kubernetes.io/limit-connections": "1"}},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [path]}}]}
        }]),
        origin.addr(),
    );
    let port = start_fast(plan);
    {
        let mut first = connect(port);
        first.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        thread::sleep(Duration::from_millis(200));
    }
    thread::sleep(Duration::from_millis(200));
    let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", Duration::from_secs(2)));
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(origin.connections(), 2);
}

#[test]
fn head_request_has_no_body() {
    let origin = RecordingOrigin::with_handler(|_, req, sock| {
        let resp: &[u8] = if req.starts_with(b"HEAD") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
        };
        sock.write_all(resp).is_ok()
    });
    let port = plain(&origin);
    let mut sock = connect(port);
    sock.write_all(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let mut pending = Vec::new();
    let mut tmp = [0u8; 4096];
    while !text(&pending).contains("hello") {
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        pending.extend_from_slice(&tmp[..n]);
    }
    let all = text(&pending);
    let first_end = all.find("\r\n\r\n").unwrap() + 4;
    assert!(all[..first_end].to_ascii_lowercase().contains("content-length: 5"), "{all}");
    assert!(all[first_end..].starts_with("HTTP/1.1 200"), "{all}");
    assert!(all.ends_with("hello"), "{all}");
}

#[test]
fn expect_100_continue_answered_by_proxy() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = plain(&origin);
    let mut sock = connect(port);
    sock.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n").unwrap();
    let mut tmp = [0u8; 256];
    let n = sock.read(&mut tmp).unwrap();
    assert!(text(&tmp[..n]).starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "{}", text(&tmp[..n]));
    sock.write_all(b"hello").unwrap();
    let mut pending = Vec::new();
    let (head, _) = read_response(&mut sock, &mut pending);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let seen = origin.received_text();
    assert!(seen.ends_with("hello"), "{seen}");
    assert!(!seen.to_ascii_lowercase().contains("expect:"), "{seen}");
}

#[test]
fn websocket_upgrade_tunnels() {
    let origin = RecordingOrigin::with_handler(|_, _, sock| {
        if sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").is_err() {
            return false;
        }
        let mut tmp = [0u8; 64];
        while let Ok(n) = sock.read(&mut tmp) {
            if n == 0 || sock.write_all(&tmp[..n]).is_err() {
                break;
            }
        }
        false
    });
    let port = plain(&origin);
    let mut sock = connect(port);
    sock.write_all(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
    let mut got = Vec::new();
    let mut tmp = [0u8; 512];
    while !text(&got).contains("\r\n\r\n") {
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&tmp[..n]);
    }
    assert!(text(&got).starts_with("HTTP/1.1 101"), "{}", text(&got));
    sock.write_all(b"ping").unwrap();
    let n = sock.read(&mut tmp).unwrap();
    assert_eq!(&tmp[..n], b"ping");
}

fn short_timeouts() -> hyperbyte_gateway::runtime::ServeOptions {
    hyperbyte_gateway::runtime::ServeOptions {
        client_header_timeout: Duration::from_secs(1),
        client_body_timeout: Duration::from_secs(1),
        keepalive_timeout: Duration::from_secs(1),
        ..Default::default()
    }
}

#[test]
fn header_timeout_closes_without_response() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_fast_with(static_plan("a", "/", vec![origin.addr()], 443), short_timeouts());
    let mut sock = connect(port);
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n").unwrap();
    let took = closed_silently_within(&mut sock, Duration::from_secs(4));
    assert!(took >= Duration::from_millis(900), "closed too early: {took:?}");
}

#[test]
fn body_timeout_closes_without_response() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_fast_with(static_plan("a", "/", vec![origin.addr()], 443), short_timeouts());
    let mut sock = connect(port);
    sock.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc").unwrap();
    closed_silently_within(&mut sock, Duration::from_secs(4));
}

#[test]
fn keepalive_idle_timeout_closes() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_fast_with(static_plan("a", "/", vec![origin.addr()], 443), short_timeouts());
    let mut sock = connect(port);
    sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let mut pending = Vec::new();
    let (head, _) = read_response(&mut sock, &mut pending);
    assert!(head.contains("Connection: keep-alive"), "{head}");
    closed_silently_within(&mut sock, Duration::from_secs(4));
}

#[test]
fn keepalive_requests_limit_closes_after_the_last() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let opts = hyperbyte_gateway::runtime::ServeOptions { keepalive_requests: 3, ..Default::default() };
    let port = start_fast_with(static_plan("a", "/", vec![origin.addr()], 443), opts);
    let mut sock = connect(port);
    let mut pending = Vec::new();
    for i in 1..=3 {
        sock.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        let (head, _) = read_response(&mut sock, &mut pending);
        let want = if i == 3 { "Connection: close" } else { "Connection: keep-alive" };
        assert!(head.contains(want), "request {i}: {head}");
    }
    closed_silently_within(&mut sock, Duration::from_secs(2));
}

fn with_dead_endpoint(origin: &RecordingOrigin) -> u16 {
    let dead: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    start_fast(static_plan("a", "/", vec![dead, origin.addr()], 443))
}

#[test]
fn connect_failure_retries_next_endpoint() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = with_dead_endpoint(&origin);
    for i in 0..10 {
        let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", WAIT));
        assert!(resp.starts_with("HTTP/1.1 200"), "request {i}: {resp}");
    }
}

#[test]
fn a_post_goes_past_an_endpoint_that_refuses_the_connection() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = with_dead_endpoint(&origin);
    let statuses: Vec<String> = (0..4)
        .map(|_| {
            let resp = text(&exchange(port, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi", WAIT));
            resp.lines().next().unwrap_or("").to_string()
        })
        .collect();
    assert!(statuses.iter().all(|s| s.contains(" 200")), "{statuses:?}");
    assert_eq!(origin.received_text().matches("POST / ").count(), 4, "once each");
}

#[test]
fn https_backend_on_port_80_is_served_via_pingora() {
    let dir = temp_dir("handoff");
    let origin = TlsOrigin::start(&dir);
    let sock = dir.join("h1.sock");
    start_pingora_uds(https_plan("a", origin.addr), &sock);
    let opts = hyperbyte_gateway::runtime::ServeOptions { handoff: Some(sock.clone()), ..Default::default() };
    let port = start_fast_with(https_plan("a", origin.addr), opts);
    let resp = text(&exchange(port, b"GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", Duration::from_secs(3)));
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let seen = origin.received_text();
    assert!(seen.starts_with("GET /x HTTP/1.1\r\n"), "{seen}");
    assert!(seen.contains("X-Forwarded-For: 127.0.0.1\r\n") || seen.contains("x-forwarded-for: 127.0.0.1\r\n"), "{seen}");
}

#[test]
fn handoff_strips_spoofed_client_addr() {
    let dir = temp_dir("spoof");
    let origin = TlsOrigin::start(&dir);
    let sock = dir.join("h1.sock");
    start_pingora_uds(https_plan("a", origin.addr), &sock);
    let opts = hyperbyte_gateway::runtime::ServeOptions { handoff: Some(sock.clone()), ..Default::default() };
    let fast = start_fast_with(https_plan("a", origin.addr), opts);
    let direct = start_pingora(https_plan("a", origin.addr));
    for port in [fast, direct] {
        let resp = text(&exchange(
            port,
            b"GET / HTTP/1.1\r\nHost: a\r\nX-Hb-Client-Addr: 6.6.6.6\r\nConnection: close\r\n\r\n",
            Duration::from_secs(3),
        ));
        assert!(resp.starts_with("HTTP/1.1 200"), "port {port}: {resp}");
    }
    let seen = origin.received_text().to_ascii_lowercase();
    assert_eq!(seen.matches("x-real-ip: 127.0.0.1\r\n").count(), 2, "{seen}");
    assert!(!seen.contains("6.6.6.6"), "{seen}");
    assert!(!seen.contains("x-hb-client-addr"), "{seen}");
}

#[test]
fn pingora_ignores_client_addr_header_on_tcp() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = start_pingora(static_plan("a", "/", vec![origin.addr()], 443));
    let resp = text(&exchange(
        port,
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Hb-Client-Addr: 6.6.6.6\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    ));
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let seen = origin.received_text().to_ascii_lowercase();
    assert!(seen.contains("x-real-ip: 127.0.0.1\r\n"), "{seen}");
    assert!(!seen.contains("6.6.6.6"), "{seen}");
    assert!(!seen.contains("x-hb-client-addr"), "{seen}");
}

#[test]
fn pingora_trusts_client_addr_header_on_handoff_socket() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let dir = temp_dir("trust");
    let sock = dir.join("h1.sock");
    start_pingora_uds(static_plan("a", "/", vec![origin.addr()], 443), &sock);
    let mut uds = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    uds.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    uds.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nX-Hb-Client-Addr: 10.9.9.9\r\nConnection: close\r\n\r\n").unwrap();
    let mut resp = Vec::new();
    let _ = uds.read_to_end(&mut resp);
    assert!(text(&resp).starts_with("HTTP/1.1 200"), "{}", text(&resp));
    let seen = origin.received_text().to_ascii_lowercase();
    assert!(seen.contains("x-real-ip: 10.9.9.9\r\n"), "{seen}");
    assert!(seen.contains("x-forwarded-for: 10.9.9.9\r\n"), "{seen}");
    assert!(!seen.contains("x-hb-client-addr"), "{seen}");
}

#[test]
fn a_panicking_request_does_not_take_down_the_worker() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let mut plan = static_plan("a", "/", vec![origin.addr()], 443);
    // A corrupt host index makes routing panic for Host: boom.
    plan.exact_hosts.insert("boom".into(), vec![99]);
    let port = start_fast(plan);
    let boom = exchange(port, b"GET / HTTP/1.1\r\nHost: boom\r\n\r\n", WAIT);
    assert!(boom.is_empty(), "{}", text(&boom));
    thread::sleep(Duration::from_millis(100));
    let ok = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", WAIT));
    assert!(ok.starts_with("HTTP/1.1 200"), "worker gone after a panic: {ok:?}");
}

fn big_head_origin() -> RecordingOrigin {
    RecordingOrigin::with_handler(|_, _, sock| {
        let resp = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 2\r\n\r\nok", "v".repeat(6000));
        sock.write_all(resp.as_bytes()).is_ok()
    })
}

fn buffer_plan(origin: &RecordingOrigin, annotations: serde_json::Value) -> hyperbyte_gateway::plan::Plan {
    let path = serde_json::json!({"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    plan_for_ingresses(
        serde_json::json!([{
            "metadata": {"name": "app", "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [path]}}]}
        }]),
        origin.addr(),
    )
}

#[test]
fn proxy_buffer_size_bounds_the_response_head() {
    let origin = big_head_origin();
    let default = start_fast(buffer_plan(&origin, serde_json::json!({})));
    let resp = text(&exchange(default, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", WAIT));
    assert!(resp.starts_with("HTTP/1.1 502"), "4k default, as ingress-nginx: {}", &resp[..resp.len().min(80)]);
    let raised = start_fast(buffer_plan(&origin, serde_json::json!({"nginx.ingress.kubernetes.io/proxy-buffer-size": "16k"})));
    let resp = text(&exchange(raised, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", WAIT));
    assert!(resp.starts_with("HTTP/1.1 200") && resp.ends_with("ok"), "{}", &resp[..resp.len().min(80)]);
}

#[test]
fn proxy_ssl_verify_on_rejects_a_self_signed_backend() {
    let dir = temp_dir("verify-on");
    let origin = TlsOrigin::start(&dir);
    let mut plan = https_plan("a", origin.addr);
    plan.hosts[0].paths[0].proxy_ssl_verify = true;
    let port = start_pingora(plan);
    let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", Duration::from_secs(3)));
    assert!(resp.starts_with("HTTP/1.1 502"), "verification on must refuse a self-signed cert: {resp}");
    let default = start_pingora(https_plan("a", origin.addr));
    let resp = text(&exchange(default, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", Duration::from_secs(3)));
    assert!(resp.starts_with("HTTP/1.1 200"), "default is nginx's proxy_ssl_verify off: {resp}");
}

fn header_count(resp: &str, name: &str) -> usize {
    let head = resp.split("\r\n\r\n").next().unwrap_or("");
    head.lines().filter(|l| l.to_ascii_lowercase().starts_with(&format!("{}:", name.to_ascii_lowercase()))).count()
}

#[test]
fn local_replies_have_one_content_type_and_a_date() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let port = plain(&origin);
    let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: nobody\r\nConnection: close\r\n\r\n", WAIT));
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    assert_eq!(header_count(&resp, "content-type"), 1, "{resp}");
    assert_eq!(header_count(&resp, "date"), 1, "nginx always sends Date: {resp}");
    let date = resp.lines().find(|l| l.to_ascii_lowercase().starts_with("date:")).unwrap();
    assert!(date.ends_with(" GMT"), "HTTP-date format: {date}");
}

#[test]
fn bodyless_204_has_no_content_type() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let path = serde_json::json!({"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    let plan = plan_for_ingresses(
        serde_json::json!([{
            "metadata": {"name": "cors", "namespace": "shop", "annotations": {"nginx.ingress.kubernetes.io/enable-cors": "true"}},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [path]}}]}
        }]),
        origin.addr(),
    );
    let port = start_fast(plan);
    let resp = text(&exchange(port, b"OPTIONS / HTTP/1.1\r\nHost: a\r\nOrigin: https://x\r\nConnection: close\r\n\r\n", WAIT));
    assert!(resp.starts_with("HTTP/1.1 204"), "{resp}");
    assert_eq!(header_count(&resp, "content-type"), 0, "{resp}");
}

fn app_root_plan(origin: &RecordingOrigin) -> hyperbyte_gateway::plan::Plan {
    let path = serde_json::json!({"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    plan_for_ingresses(
        serde_json::json!([{
            "metadata": {"name": "root", "namespace": "shop", "annotations": {"nginx.ingress.kubernetes.io/app-root": "/app"}},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [path]}}]}
        }]),
        origin.addr(),
    )
}

#[test]
fn app_root_redirect_is_absolute_on_both_engines() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    for port in [start_fast(app_root_plan(&origin)), start_pingora(app_root_plan(&origin))] {
        let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", Duration::from_secs(2)));
        assert!(resp.starts_with("HTTP/1.1 302"), "{resp}");
        let loc = resp.lines().find(|l| l.to_ascii_lowercase().starts_with("location:")).unwrap_or("");
        assert_eq!(loc.split_once(':').unwrap().1.trim(), "http://a/app", "{resp}");
    }
}

fn basic_auth_plan(origin: &RecordingOrigin) -> hyperbyte_gateway::plan::Plan {
    let ing = serde_json::json!({
        "metadata": {"name": "auth", "namespace": "shop", "annotations": {"nginx.ingress.kubernetes.io/auth-type": "basic"}},
        "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
        ]}}]}
    });
    let mut plan = plan_for_ingresses(serde_json::json!([ing.clone()]), origin.addr());
    let ing: k8s_openapi::api::networking::v1::Ingress = serde_json::from_value(ing).unwrap();
    hyperbyte_gateway::controller::apply_basic_auth(&mut plan, &ing, hyperbyte_gateway::plan::BasicAuth::from_htpasswd("bob:secret"));
    plan
}

#[test]
fn authorization_is_not_forwarded_after_basic_auth() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    for port in [start_fast(basic_auth_plan(&origin)), start_pingora(basic_auth_plan(&origin))] {
        let resp = text(&exchange(
            port,
            b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic Ym9iOnNlY3JldA==\r\nConnection: close\r\n\r\n",
            Duration::from_secs(2),
        ));
        assert!(resp.starts_with("HTTP/1.1 200"), "port {port}: {resp}");
    }
    let seen = origin.received_text().to_ascii_lowercase();
    assert_eq!(seen.matches("get / http/1.1").count(), 2, "{seen}");
    assert!(!seen.contains("authorization:"), "ingress-nginx strips the credentials: {seen}");
}

fn affinity_plan(origin: &RecordingOrigin, extra: serde_json::Value) -> hyperbyte_gateway::plan::Plan {
    let mut ann =
        serde_json::json!({"nginx.ingress.kubernetes.io/affinity": "cookie", "nginx.ingress.kubernetes.io/session-cookie-name": "STICKY"});
    ann.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let path = serde_json::json!({"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}});
    plan_for_ingresses(
        serde_json::json!([{"metadata": {"name": "s", "namespace": "shop", "annotations": ann},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [path]}}]}}]),
        origin.addr(),
    )
}

#[test]
fn affinity_cookie_has_max_age_only_when_set() {
    let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
    let cookie = |port: u16| {
        let resp = text(&exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", Duration::from_secs(5)));
        resp.lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .map(str::to_string)
            .unwrap_or_else(|| format!("<no set-cookie> {resp:?}"))
    };
    for start in [start_fast as fn(hyperbyte_gateway::plan::Plan) -> u16, start_pingora] {
        let session = cookie(start(affinity_plan(&origin, serde_json::json!({}))));
        assert!(session.contains("STICKY=") && !session.contains("Max-Age"), "session cookie: {session}");
        let lasting =
            cookie(start(affinity_plan(&origin, serde_json::json!({"nginx.ingress.kubernetes.io/session-cookie-max-age": "60"}))));
        assert!(lasting.contains("Max-Age=60"), "{lasting}");
    }
}
