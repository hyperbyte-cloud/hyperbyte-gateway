//! The config channel between the controller and data planes: TLS pinned to the
//! controller's CA, ServiceAccount-token authentication, and a snapshot per identity.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hyperbyte_gateway::controller::ca::Ca;
use hyperbyte_gateway::controller::push::{self, Authenticator, ServeOptions, Store, Subscription};
use hyperbyte_gateway::controller::snapshot::Snapshot;

mod support;

struct Fixed;

#[async_trait::async_trait]
impl Authenticator for Fixed {
    async fn service_account(&self, token: &str) -> Option<(String, String)> {
        match token {
            "web-token" => Some(("gw".into(), "web-hyperbyte".into())),
            "stranger-token" => Some(("gw".into(), "stranger".into())),
            _ => None,
        }
    }
}

fn snapshot(gateway: &str) -> Snapshot {
    serde_json::from_value(serde_json::json!({
        "gateways": [{"metadata": {"name": gateway, "namespace": "gw"}, "spec": {"gatewayClassName": "hyperbyte", "listeners": []}}]
    }))
    .unwrap()
}

struct Server {
    port: u16,
    ca: Vec<u8>,
    store: Store,
    _rt: tokio::runtime::Runtime,
}

fn server() -> Server {
    server_renewing(Duration::from_secs(3600), Arc::default())
}

/// `issued` counts the certificates.
fn server_renewing(renew_after: Duration, issued: Arc<std::sync::atomic::AtomicUsize>) -> Server {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let ca = Ca::generate().unwrap();
    let ca_pem = ca.cert_pem().unwrap();
    let issue = move || {
        issued.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ca.issue_server(&["config.test".into()])
    };
    let store = Store::default();
    let port = support::free_port();
    let listener = rt.block_on(tokio::net::TcpListener::bind(("127.0.0.1", port))).unwrap();
    let opts = ServeOptions {
        wait_for_entry: Duration::from_millis(300),
        heartbeat: Duration::from_millis(200),
        max_stream: Duration::from_secs(60),
        renew_after,
    };
    rt.spawn(push::serve(listener, issue, store.clone(), Arc::new(Fixed), opts));
    Server { port, ca: ca_pem, store, _rt: rt }
}

fn subscription(s: &Server, token: &str, ca: &[u8]) -> Subscription {
    let dir = support::temp_dir("config-push");
    let path = dir.join(format!("token-{}-{token}", s.port));
    std::fs::write(&path, token).unwrap();
    Subscription { address: format!("127.0.0.1:{}", s.port), server_name: "config.test".into(), ca_pem: ca.to_vec(), token_path: path }
}

/// Run one stream on its own runtime; collect gateway names until `want` arrive or the stream ends.
fn receive(sub: Subscription, want: usize, publish_after_first: Option<(Store, HashMap<String, Snapshot>)>) -> anyhow::Result<Vec<String>> {
    receive_for(sub, want, publish_after_first, Duration::from_secs(10))
}

fn receive_for(
    sub: Subscription,
    want: usize,
    publish_after_first: Option<(Store, HashMap<String, Snapshot>)>,
    wait: Duration,
) -> anyhow::Result<Vec<String>> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async move {
        let mut seen = Vec::new();
        let mut later = publish_after_first;
        let result = tokio::time::timeout(
            wait,
            push::stream_once(&sub, |snap| {
                seen.push(snap.gateways[0].metadata.name.clone().unwrap_or_default());
                if let Some((store, next)) = later.take() {
                    store.publish(next);
                }
                seen.len() < want
            }),
        )
        .await;
        match result {
            Ok(Ok(())) => Ok(seen),
            Ok(Err(err)) => Err(err),
            Err(_) => Ok(seen),
        }
    })
}

#[test]
fn a_data_plane_receives_its_snapshot_and_each_change() {
    let s = server();
    s.store.publish(HashMap::from([("gw/web-hyperbyte".to_string(), snapshot("web"))]));
    let next = HashMap::from([("gw/web-hyperbyte".to_string(), snapshot("web-v2"))]);
    let seen = receive(subscription(&s, "web-token", &s.ca), 2, Some((s.store.clone(), next))).unwrap();
    assert_eq!(seen, ["web", "web-v2"]);
}

#[test]
fn an_unchanged_publish_sends_nothing_new() {
    let s = server();
    let map = HashMap::from([("gw/web-hyperbyte".to_string(), snapshot("web"))]);
    s.store.publish(map.clone());
    let seen = receive_for(subscription(&s, "web-token", &s.ca), 2, Some((s.store.clone(), map)), Duration::from_millis(1500)).unwrap();
    assert_eq!(seen, ["web"], "same content, same version: no resend (the stream heartbeats until the timeout)");
}

#[test]
fn an_invalid_token_is_refused() {
    let s = server();
    s.store.publish(HashMap::from([("gw/web-hyperbyte".to_string(), snapshot("web"))]));
    let err = receive(subscription(&s, "forged", &s.ca), 1, None).unwrap_err();
    assert!(err.to_string().contains("401"), "{err}");
}

#[test]
fn a_valid_token_for_another_service_account_gets_nothing() {
    let s = server();
    s.store.publish(HashMap::from([("gw/web-hyperbyte".to_string(), snapshot("web"))]));
    let err = receive(subscription(&s, "stranger-token", &s.ca), 1, None).unwrap_err();
    assert!(err.to_string().contains("403"), "{err}");
}

#[test]
fn a_server_signed_by_another_ca_is_not_trusted() {
    let s = server();
    s.store.publish(HashMap::from([("gw/web-hyperbyte".to_string(), snapshot("web"))]));
    let stranger = Ca::generate().unwrap().cert_pem().unwrap();
    let err = receive(subscription(&s, "web-token", &stranger), 1, None).unwrap_err();
    assert!(err.to_string().to_lowercase().contains("certificate"), "{err}");
}

#[test]
fn the_token_is_never_sent_to_an_untrusted_server() {
    // A plain listener that records what it gets: the TLS handshake must fail first.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let got = std::thread::spawn(move || {
        use std::io::Read;
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = Vec::new();
        let _ = sock.read_to_end(&mut buf);
        buf
    });
    let ca = Ca::generate().unwrap().cert_pem().unwrap();
    let dir = support::temp_dir("config-push");
    let path = dir.join("token-plain");
    std::fs::write(&path, "web-token").unwrap();
    let sub = Subscription { address: format!("127.0.0.1:{port}"), server_name: "config.test".into(), ca_pem: ca, token_path: path };
    assert!(receive(sub, 1, None).is_err());
    let bytes = got.join().unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("web-token"));
}

#[test]
fn the_server_certificate_is_renewed_without_a_restart() {
    let issued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let s = server_renewing(Duration::from_millis(50), Arc::clone(&issued));
    s.store.publish([("gw/web-hyperbyte".to_string(), snapshot("web"))].into());
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(80));
        let mut got = false;
        let _ = rt.block_on(push::stream_once(&subscription(&s, "web-token", &s.ca), |_| {
            got = true;
            false
        }));
        assert!(got, "the renewed certificate is trusted");
    }
    assert_eq!(issued.load(std::sync::atomic::Ordering::SeqCst), 4, "one at the start, one per late connection");
}
