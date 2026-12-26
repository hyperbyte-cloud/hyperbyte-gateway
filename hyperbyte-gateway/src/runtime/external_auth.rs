//! Ask the service at `auth-url` whether a request may in, as nginx's `auth_request` does.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use http::{HeaderName, HeaderValue};
use pingora::connectors::http::Connector;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::HttpPeer;
use pingora::protocols::http::client::HttpSession;

use crate::plan::ExternalAuth;

/// The service's word.
#[derive(Debug)]
pub enum Said {
    Yes {
        cookies: Vec<HeaderValue>,
        /// `auth-response-headers`. What the service left out is `None`: the client must not be
        /// the one to say it.
        headers: Vec<(HeaderName, Option<HeaderValue>)>,
    },
    Unauthorized {
        cookies: Vec<HeaderValue>,
        challenge: Vec<HeaderValue>,
    },
    Forbidden {
        cookies: Vec<HeaderValue>,
    },
    /// It could not be asked, or its answer is neither yes nor no. Nobody gets in.
    Broken(String),
}

/// How long the service may take.
#[derive(Clone, Copy)]
pub struct Patience {
    pub connect: Duration,
    pub read: Duration,
    pub send: Duration,
}

/// What the client says that the service must not take for the gateway's word, and what
/// belongs to the client's connection.
fn is_kept_back(name: &str) -> bool {
    const OURS: [&str; 19] = [
        "host",
        "connection",
        "keep-alive",
        "te",
        "transfer-encoding",
        "content-length",
        "upgrade",
        "expect",
        "proxy",
        "x-real-ip",
        "x-scheme",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "x-forwarded-scheme",
        "x-sent-from",
        "x-auth-request-redirect",
        "x-request-id",
    ];
    OURS.contains(&name) || ["x-hb-", "x-original-", "ssl-client-"].iter().any(|start| name.starts_with(start))
}

/// `about`: what the gateway knows of the request, for the service.
pub async fn ask(
    auth: &ExternalAuth,
    url: &str,
    client: &RequestHeader,
    about: &[(&'static str, &str)],
    patience: Patience,
    local_ok: bool,
) -> Said {
    match exchange(auth, url, client, about, patience, local_ok).await {
        Ok(answer) => judge(auth, &answer),
        Err(why) => Said::Broken(why),
    }
}

fn judge(auth: &ExternalAuth, answer: &ResponseHeader) -> Said {
    let all = |name: &str| answer.headers.get_all(name).iter().cloned().collect::<Vec<_>>();
    let cookies = all("set-cookie");
    match answer.status.as_u16() {
        200..=299 => Said::Yes {
            cookies,
            headers: auth.response_headers.iter().map(|name| (name.clone(), answer.headers.get(name).cloned())).collect(),
        },
        401 => Said::Unauthorized { cookies, challenge: all("www-authenticate") },
        403 => Said::Forbidden { cookies },
        other => Said::Broken(format!("it answered {other}")),
    }
}

async fn exchange(
    auth: &ExternalAuth,
    url: &str,
    client: &RequestHeader,
    about: &[(&'static str, &str)],
    patience: Patience,
    local_ok: bool,
) -> Result<ResponseHeader, String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("{e}"))?;
    let (Some(host), tls) = (uri.host(), uri.scheme_str() == Some("https")) else {
        return Err("no host".into());
    };
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let mut peer = HttpPeer::new(address(host, port, local_ok).await?, tls, host.trim_matches(['[', ']']).to_string());
    peer.options.connection_timeout = Some(patience.connect);
    peer.options.total_connection_timeout = Some(patience.connect);
    peer.options.read_timeout = Some(patience.read);
    peer.options.write_timeout = Some(patience.send);
    peer.options.idle_timeout = Some(Duration::from_secs(60));
    // As nginx, whose `proxy_ssl_verify` is off.
    peer.options.verify_cert = false;
    peer.options.verify_hostname = false;
    peer.group_key = super::upstream::worker_index();

    let target = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let method = auth.method.as_ref().map_or("GET", |method| method.as_str());
    let request = request(method, target, host, client, about).map_err(|e| format!("{e}"))?;
    static CONNECTOR: OnceLock<Connector> = OnceLock::new();
    let connector = CONNECTOR.get_or_init(|| Connector::new(None));
    let mut attempt = 0;
    loop {
        let (mut session, reused) = connector.get_http_session(&peer).await.map_err(|e| format!("{e}"))?;
        match talk(&mut session, request.clone(), patience).await {
            Ok((answer, clean)) => {
                if clean {
                    connector.release_http_session(session, &peer, Some(Duration::from_secs(60))).await;
                }
                return Ok(answer);
            }
            // A kept connection the service had closed by then. Asking again does no harm.
            Err(_) if reused && attempt < 2 => attempt += 1,
            Err(why) => return Err(why),
        }
    }
}

fn request(
    method: &str,
    target: &str,
    host: &str,
    client: &RequestHeader,
    about: &[(&'static str, &str)],
) -> pingora::Result<RequestHeader> {
    let mut out = RequestHeader::build(method, target.as_bytes(), Some(client.headers.len() + about.len() + 1))?;
    for (name, value) in client.headers.iter().filter(|(name, _)| !is_kept_back(name.as_str())) {
        out.append_header(name.clone(), value.clone())?;
    }
    out.insert_header("Host", host)?;
    for (name, value) in about.iter().filter(|(_, value)| !value.is_empty()) {
        out.insert_header(*name, *value)?;
    }
    Ok(out)
}

/// The answer, and whether the connection can be used again.
async fn talk(session: &mut HttpSession, request: RequestHeader, patience: Patience) -> Result<(ResponseHeader, bool), String> {
    session.set_read_timeout(Some(patience.read));
    session.set_write_timeout(Some(patience.send));
    session.write_request_header(Box::new(request)).await.map_err(|e| format!("{e}"))?;
    session.finish_request_body().await.map_err(|e| format!("{e}"))?;
    let answer = loop {
        session.read_response_header().await.map_err(|e| format!("{e}"))?;
        match session.response_header() {
            Some(answer) if answer.status.is_informational() => {}
            Some(answer) => break answer.clone(),
            None => return Err("no answer".into()),
        }
    };
    // Its body is of no interest, but has to be out of the way.
    let mut left = 64 * 1024usize;
    while let Ok(Some(piece)) = session.read_response_body().await {
        match left.checked_sub(piece.len()) {
            Some(rest) => left = rest,
            None => return Ok((answer, false)),
        }
    }
    let clean = session.response_done();
    Ok((answer, clean))
}

/// One of the addresses of `host`, taking turns.
async fn address(host: &str, port: u16, local_ok: bool) -> Result<SocketAddr, String> {
    type Known = HashMap<String, (Instant, Vec<IpAddr>)>;
    static KNOWN: Mutex<Option<Known>> = Mutex::new(None);
    const FRESH: Duration = Duration::from_secs(10);
    let allowed = |ip: &IpAddr| local_ok || crate::names::may_be_a_backend(ip);
    let pick = |ips: &[IpAddr]| -> Result<SocketAddr, String> {
        static TURN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let turn = TURN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ips.get(turn % ips.len().max(1)).map(|ip| SocketAddr::new(*ip, port)).ok_or_else(|| "no usable address".to_string())
    };
    let bare = host.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if allowed(&ip) { pick(&[ip]) } else { Err("an address of the gateway's own".into()) };
    }
    let known = KNOWN.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|known| known.get(bare).cloned());
    match &known {
        Some((at, ips)) if at.elapsed() < FRESH => return pick(ips),
        _ => {}
    }
    match crate::names::resolve(bare).await {
        Ok(ips) => {
            let mut all = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
            let all = all.get_or_insert_default();
            // With `$host` in auth-url the names are the clients' to choose.
            if all.len() >= 1000 {
                all.retain(|_, (at, _)| at.elapsed() < FRESH);
            }
            if all.len() < 1000 {
                all.insert(bare.to_string(), (Instant::now(), ips.clone()));
            }
            pick(&ips)
        }
        // DNS may be down for a moment; what it last said is most likely still true.
        Err(why) => known.map_or(Err(why), |(_, ips)| pick(&ips)),
    }
}
