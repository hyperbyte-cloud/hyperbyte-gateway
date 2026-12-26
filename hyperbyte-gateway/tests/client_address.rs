//! Whom a request is taken to be from, behind a load balancer or a CDN: `use-forwarded-headers`
//! and `use-proxy-protocol`, however the client connects.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::json;

mod support;
use support::stack::{Stack, Via, EVERY_WAY};
use support::*;

/// Send `prefix` as it is, then one GET over HTTP, HTTPS or HTTP/2. The status, or 0 when the
/// connection was closed without an answer.
fn ask(stack: &Stack, via: Via, prefix: &[u8], headers: &[(&str, &str)]) -> (u16, String) {
    let mut sock = TcpStream::connect(("127.0.0.1", if via == Via::Http { stack.http } else { stack.https })).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.set_nodelay(true).unwrap();
    // In two parts, as a network may deliver it.
    let (one, two) = prefix.split_at(prefix.len() / 2);
    sock.write_all(one).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let _ = sock.write_all(two);
    if via == Via::Http {
        return http1(sock, headers);
    }
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.set_alpn_protos(if via == Via::H2 { b"\x02h2" } else { b"\x08http/1.1" }).unwrap();
    match b.build().configure().unwrap().connect("a", sock) {
        Ok(tls) if via == Via::H2 => http2(tls, headers),
        Ok(tls) => http1(tls, headers),
        Err(_) => (0, String::new()),
    }
}

fn http1(mut sock: impl Read + Write, headers: &[(&str, &str)]) -> (u16, String) {
    let lines: String = headers.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
    let _ = sock.write_all(format!("GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{lines}\r\n").as_bytes());
    let mut got = Vec::new();
    let _ = sock.read_to_end(&mut got);
    let got = text(&got);
    (got.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0), got)
}

fn http2(mut sock: impl Read + Write, headers: &[(&str, &str)]) -> (u16, String) {
    let frame = |kind: u8, flags: u8, stream: u32, body: &[u8]| {
        [&(body.len() as u32).to_be_bytes()[1..], &[kind, flags], &stream.to_be_bytes(), body].concat()
    };
    let text = |s: &str| [&[s.len() as u8], s.as_bytes()].concat();
    let fixed = [(":method", "GET"), (":scheme", "https"), (":path", "/x"), (":authority", "a")];
    let block: Vec<u8> =
        fixed.iter().chain(headers).flat_map(|(name, value)| [vec![0], text(&name.to_lowercase()), text(value)].concat()).collect();
    let _ = sock.write_all(&[b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), frame(4, 0, 0, b""), frame(1, 5, 1, &block)].concat());
    loop {
        let mut head = [0; 9];
        if sock.read_exact(&mut head).is_err() {
            return (0, String::new());
        }
        let mut body = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
        if sock.read_exact(&mut body).is_err() || head[3] == 7 {
            return (0, String::new());
        }
        if head[3] == 1 {
            return (hpack_status(&body), String::from_utf8_lossy(&body).into_owned());
        }
    }
}

/// `:status` comes first: an entry of the static table, or a literal with its name from there.
fn hpack_status(block: &[u8]) -> u16 {
    match block {
        [first, ..] if (0x88..=0x8e).contains(first) => [200, 204, 206, 304, 400, 404, 500][usize::from(first - 0x88)],
        [_, 0x03, digits @ ..] => String::from_utf8_lossy(&digits[..3]).parse().unwrap(),
        // In Huffman code 0, 1 and 2 have five bits, the other digits six (RFC 7541, appendix B).
        [_, length, coded @ ..] if length & 0x80 != 0 => {
            let bits = coded[..usize::from(length & 0x7f)].iter().fold(0u32, |all, byte| all << 8 | u32::from(*byte));
            let mut left = 8 * u32::from(length & 0x7f);
            let mut take = |n: u32| {
                left -= n;
                bits >> left & ((1 << n) - 1)
            };
            (0..3).fold(0, |status, _| {
                let five = take(5);
                let digit = if five < 3 { five } else { (five << 1 | take(1)) - 0b011001 + 3 };
                status * 10 + digit as u16
            })
        }
        other => panic!("{:02x?}", &other[..other.len().min(8)]),
    }
}

/// Ingress `/` on host `a` with these annotations and this ConfigMap.
fn plan(origin: &RecordingOrigin, annotations: serde_json::Value, config: serde_json::Value) -> hyperbyte_gateway::plan::Plan {
    let annotations: serde_json::Map<_, _> =
        annotations.as_object().unwrap().iter().map(|(k, v)| (format!("nginx.ingress.kubernetes.io/{k}"), v.clone())).collect();
    plan_for(
        json!([{"metadata": {"name": "i", "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "a", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}}]),
        origin.addr(),
        config,
    )
}

fn seen_by(origin: &RecordingOrigin, before: usize) -> String {
    text(&origin.received()[before..]).to_lowercase()
}

#[test]
fn a_trusted_proxys_word_reaches_the_backend_and_the_allow_list() {
    let headers = [("X-Forwarded-For", "6.6.6.6, 203.0.113.7"), ("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "shop.example")];
    for via in EVERY_WAY {
        for (trusted, allowed, status) in [
            ("127.0.0.0/8", "203.0.113.0/24", 200),
            // What the client itself wrote in front counts for nothing.
            ("127.0.0.0/8", "6.6.6.6", 403),
            ("127.0.0.0/8", "127.0.0.1", 403),
            // Whoever connects here is no trusted proxy.
            ("10.0.0.0/8", "203.0.113.0/24", 403),
            ("10.0.0.0/8", "127.0.0.1", 200),
        ] {
            let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
            let config = json!({"use-forwarded-headers": "true", "proxy-real-ip-cidr": trusted});
            let stack = Stack::start(plan(&origin, json!({"whitelist-source-range": allowed}), config));
            assert_eq!(ask(&stack, via, b"", &headers).0, status, "{via:?}: trusting {trusted}, allowing {allowed}");
            if status == 403 {
                assert!(origin.received().is_empty());
                continue;
            }
            let seen = seen_by(&origin, 0);
            let actual = if via == Via::Http { "http" } else { "https" };
            let (ip, scheme, host) =
                if trusted == "127.0.0.0/8" { ("203.0.113.7", "https", "shop.example") } else { ("127.0.0.1", actual, "a") };
            for line in [
                format!("host: {host}"),
                format!("x-real-ip: {ip}"),
                format!("x-forwarded-for: {ip}"),
                format!("x-forwarded-host: {host}"),
                format!("x-forwarded-proto: {scheme}"),
                format!("x-scheme: {scheme}"),
                "x-original-forwarded-for: 6.6.6.6, 203.0.113.7".into(),
                "x-original-forwarded-host: shop.example".into(),
            ] {
                assert_eq!(seen.matches(&format!("\r\n{line}\r\n")).count(), 1, "{via:?} {trusted}: {line}\n{seen}");
            }
        }
    }
}

/// A balancer that takes TLS off says so; without that, every request would be redirected to
/// HTTPS for ever.
#[test]
fn a_client_that_came_over_https_is_not_redirected() {
    for (config, proto, status) in [
        (json!({"use-forwarded-headers": "true"}), "https", 200),
        (json!({"use-forwarded-headers": "true"}), "http", 308),
        (json!({}), "https", 308),
        (json!({"use-forwarded-headers": "true", "proxy-real-ip-cidr": "10.0.0.0/8"}), "https", 308),
    ] {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan(&origin, json!({"force-ssl-redirect": "true"}), config.clone()));
        assert_eq!(ask(&stack, Via::Http, b"", &[("X-Forwarded-Proto", proto)]).0, status, "{config} {proto}");
    }
    // And the other way round: TLS here, but not between the client and the proxy.
    for via in [Via::Https, Via::H2] {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan(&origin, json!({"force-ssl-redirect": "true"}), json!({"use-forwarded-headers": "true"})));
        assert_eq!(ask(&stack, via, b"", &[("X-Forwarded-Proto", "http")]).0, 308, "{via:?}");
    }
}

fn v2(from: [u8; 4], port: u16) -> Vec<u8> {
    let mut out = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    out.extend(from);
    out.extend([10, 0, 0, 1]);
    out.extend(1234u16.to_be_bytes());
    out.extend(port.to_be_bytes());
    out
}

#[test]
fn the_proxy_protocol_names_the_client() {
    let config = |more: serde_json::Value| {
        let mut config = json!({"use-proxy-protocol": "true"});
        config.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        config
    };
    for via in EVERY_WAY {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan(&origin, json!({"whitelist-source-range": "203.0.113.0/24"}), config(json!({}))));
        for prefix in [b"PROXY TCP4 203.0.113.7 10.0.0.1 1234 443\r\n".to_vec(), v2([203, 0, 113, 7], 443)] {
            let before = origin.received().len();
            let claim = [("X-Forwarded-For", "6.6.6.6")];
            assert_eq!(ask(&stack, via, &prefix, &claim).0, 200, "{via:?}");
            let seen = seen_by(&origin, before);
            for line in ["x-real-ip: 203.0.113.7", "x-forwarded-for: 203.0.113.7", "x-forwarded-port: 443", "x-forwarded-proto: https"] {
                assert_eq!(seen.matches(&format!("\r\n{line}\r\n")).count(), 1, "{via:?} {line}: {seen}");
            }
        }
        assert_eq!(ask(&stack, via, &v2([198, 51, 100, 1], 443), &[]).0, 403, "{via:?}: somebody else");
        let before = origin.received().len();
        assert_eq!(ask(&stack, via, b"PROXY UNKNOWN\r\n", &[]).0, 403, "{via:?}: the balancer itself");
        assert_eq!(ask(&stack, via, b"", &[]).0, 0, "{via:?}: a PROXY header is not optional");
        assert_eq!(ask(&stack, via, b"PROXY nonsense\r\n", &[]).0, 0, "{via:?}");
        assert_eq!(origin.received().len(), before);

        // From one that is not trusted, it is taken off and not believed.
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan(&origin, json!({}), config(json!({"proxy-real-ip-cidr": "10.0.0.0/8"}))));
        assert_eq!(ask(&stack, via, &v2([203, 0, 113, 7], 443), &[]).0, 200, "{via:?}");
        assert!(seen_by(&origin, 0).contains("\r\nx-real-ip: 127.0.0.1\r\n"), "{via:?}");

        // A CDN in front of the balancer: the balancer names the CDN, the CDN names the client.
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let both = config(json!({"use-forwarded-headers": "true", "proxy-real-ip-cidr": "127.0.0.1,198.51.100.0/24"}));
        let stack = Stack::start(plan(&origin, json!({}), both));
        for (cdn, client) in [([198, 51, 100, 9], "203.0.113.7"), ([192, 0, 2, 1], "192.0.2.1")] {
            let before = origin.received().len();
            assert_eq!(ask(&stack, via, &v2(cdn, 443), &[("X-Forwarded-For", "203.0.113.7")]).0, 200, "{via:?}");
            assert!(seen_by(&origin, before).contains(&format!("\r\nx-real-ip: {client}\r\n")), "{via:?} {client}");
        }
    }
}

/// Without `use-proxy-protocol` nobody can name himself that way.
#[test]
fn an_unasked_for_proxy_header_is_no_request() {
    for via in EVERY_WAY {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan(&origin, json!({}), json!({})));
        let status = ask(&stack, via, b"PROXY TCP4 203.0.113.7 10.0.0.1 1234 443\r\n", &[]).0;
        assert!(status == 400 || status == 0, "{via:?}: {status}");
        assert!(origin.received().is_empty());
    }
}

#[test]
fn every_request_has_an_id() {
    for via in EVERY_WAY {
        let origin = RecordingOrigin::start(vec![OK2.to_vec()]);
        let stack = Stack::start(plan(&origin, json!({}), json!({})));
        let id = |headers: &[(&str, &str)]| {
            let before = origin.received().len();
            assert_eq!(ask(&stack, via, b"", headers).0, 200);
            let seen = seen_by(&origin, before);
            let ids: Vec<&str> = seen.lines().filter_map(|line| line.strip_prefix("x-request-id: ")).collect();
            assert_eq!(ids.len(), 1, "{via:?}: {seen}");
            ids[0].to_string()
        };
        let (one, two) = (id(&[]), id(&[]));
        assert!(one != two && one.len() == 32 && one.bytes().all(|b| b.is_ascii_hexdigit()), "{via:?}: {one} {two}");
        assert_eq!(id(&[("X-Request-ID", "from-the-client")]), "from-the-client", "{via:?}");
        assert_eq!(id(&[("X-Request-ID", "")]).len(), 32, "{via:?}: an empty one is none");

        let stack = Stack::start(plan(&origin, json!({}), json!({"generate-request-id": "false"})));
        let before = origin.received().len();
        ask(&stack, via, b"", &[]);
        assert!(!seen_by(&origin, before).contains("x-request-id"), "{via:?}");
    }
}

/// Requests that go through both engines are from the same client in each.
#[test]
fn a_handed_over_request_keeps_its_client() {
    let origin = TlsOrigin::start(&temp_dir("client-address"));
    for via in EVERY_WAY {
        for (allowed, status) in [("203.0.113.0/24", 200), ("127.0.0.1", 403)] {
            let tls = json!({"backend-protocol": "HTTPS", "whitelist-source-range": allowed});
            let recording = RecordingOrigin::start(vec![OK2.to_vec()]);
            let config =
                json!({"use-proxy-protocol": "true", "use-forwarded-headers": "true", "proxy-real-ip-cidr": "127.0.0.1,10.0.0.0/8"});
            let mut plan = plan(&recording, tls, config);
            for handle in plan.backends.values_mut() {
                let set = handle.set.load();
                let addrs = vec![origin.addr];
                handle.set.store(std::sync::Arc::new(hyperbyte_gateway::plan::BackendSet::new(
                    "x",
                    addrs,
                    set.policy.clone(),
                    set.protocol,
                )));
            }
            let stack = Stack::start(plan);
            let got = ask(&stack, via, &v2([10, 0, 0, 9], 443), &[("X-Forwarded-For", "203.0.113.7")]).0;
            assert_eq!(got, status, "{via:?}: allowing {allowed}");
        }
    }
}
