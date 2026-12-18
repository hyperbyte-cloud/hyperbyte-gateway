use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::StatusCode;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::HttpPeer;
use pingora::proxy::{ProxyHttp, Session};
use pingora::Error;
use pingora::Result;

use crate::plan::{apply_rewrite, match_on, mono_ms, PathRule, Plan};
use crate::runtime::log::AccessLog;
use crate::runtime::upstream::{build_peer, choose_endpoint};

pub struct IngressProxy {
    pub plan: Arc<ArcSwap<Plan>>,
    pub access: Option<AccessLog>,
}

pub struct Ctx {
    /// The fast engine handed this request over from an HTTPS connection.
    handoff_https: bool,
    matched: bool,
    host_idx: usize,
    path_idx: Option<usize>,
    backend_id: String,
    endpoint: Option<usize>,
    addr: Option<SocketAddr>,
    tried: Vec<SocketAddr>,
    captures: Vec<String>,
    remote: String,
    host: String,
    path: String,
    query: String,
    use_canary: bool,
    sticky: Option<SocketAddr>,
    set_cookie: Option<String>,
    held_conn: bool,
    body_bytes: usize,
    body_limit: usize,
    connect_timeout: Duration,
    read_timeout: Duration,
    send_timeout: Duration,
    ingress: String,
    namespace: String,
    service: String,
    path_label: String,
}

impl Default for Ctx {
    fn default() -> Self {
        Self {
            handoff_https: false,
            matched: false,
            host_idx: 0,
            path_idx: None,
            backend_id: String::new(),
            endpoint: None,
            addr: None,
            tried: Vec::new(),
            captures: Vec::new(),
            remote: String::new(),
            host: String::new(),
            path: String::new(),
            query: String::new(),
            use_canary: false,
            sticky: None,
            set_cookie: None,
            held_conn: false,
            body_bytes: 0,
            body_limit: 1024 * 1024,
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
            send_timeout: Duration::from_secs(60),
            ingress: String::new(),
            namespace: String::new(),
            service: String::new(),
            path_label: String::new(),
        }
    }
}

#[async_trait]
impl ProxyHttp for IngressProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx::default()
    }

    fn init_downstream_modules(&self, _modules: &mut pingora::modules::http::HttpModules) {}

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let plan = self.plan.load();
        fill_request(session, ctx);
        // The port-80 engine hands requests over a local Unix socket and names the client
        // in X-Hb-Client-Addr. Only that socket is trusted; everyone else's copy is dropped.
        let from_handoff = session.downstream_session.server_addr().is_some_and(|addr| addr.as_unix().is_some());
        if from_handoff {
            if let Some(ip) = session
                .req_header()
                .headers
                .get("x-hb-client-addr")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
            {
                ctx.remote = ip.to_string();
            }
            ctx.handoff_https = session
                .req_header()
                .headers
                .get("x-hb-forwarded-proto")
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
        }
        session.req_header_mut().remove_header("x-hb-client-addr");
        session.req_header_mut().remove_header("x-hb-forwarded-proto");
        // nginx matches locations on the normalized path and forwards the original URI.
        match crate::runtime::h1::framing::normalize_path(&ctx.path) {
            Ok(std::borrow::Cow::Owned(normal)) => ctx.path = normal,
            Ok(std::borrow::Cow::Borrowed(_)) => {}
            Err(_) => return respond(session, 400, "bad request\n").await.map(|_| true),
        }
        ctx.body_limit = plan.body_limit;
        ctx.connect_timeout = plan.connect_timeout;
        ctx.read_timeout = plan.read_timeout;
        ctx.send_timeout = plan.send_timeout;

        let header_pairs: Vec<(String, String)> = session
            .req_header()
            .headers
            .iter()
            .filter_map(|(name, value)| Some((name.as_str().to_string(), value.to_str().ok()?.to_string())))
            .collect();
        let header_refs: Vec<(&str, &str)> = header_pairs.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
        let gateway = session
            .downstream_session
            .server_addr()
            .and_then(|addr| addr.as_inet().map(|sock| sock.ip()))
            .and_then(|ip| plan.gateway_for(ip));
        let Some(found) = match_on(&plan, gateway, &ctx.host, &ctx.path, &header_refs) else {
            return respond(session, 404, "not found\n").await.map(|_| true);
        };
        ctx.matched = true;
        ctx.host_idx = found.host_idx;
        ctx.path_idx = found.path_idx;
        ctx.backend_id = found.backend_id;
        ctx.captures = found.captures;
        if ctx.backend_id.is_empty() && path_rule(&plan, ctx).and_then(|rule| rule.redirect.as_ref()).is_none() {
            return respond(session, 500, "no backend\n").await.map(|_| true);
        }

        let rule = path_rule(&plan, ctx);
        if let Some(rule) = rule {
            ctx.ingress = rule.ingress.clone();
            ctx.namespace = rule.namespace.clone();
            ctx.service = rule.service.clone();
            ctx.path_label = rule.path_label.clone();
            if let Some(limit) = rule.body_limit {
                ctx.body_limit = limit;
            }
            if let Some(t) = rule.connect_timeout {
                ctx.connect_timeout = t;
            }
            if let Some(t) = rule.read_timeout {
                ctx.read_timeout = t;
            }
            if let Some(t) = rule.send_timeout {
                ctx.send_timeout = t;
            }
            if let Some(root) = rule.app_root.as_deref() {
                if ctx.path == "/" {
                    // nginx's `rewrite ... redirect` answers with an absolute URL.
                    let scheme = if is_https(session, ctx) { "https" } else { "http" };
                    let loc = format!("{scheme}://{}{root}", ctx.host);
                    return redirect(session, 302, &loc).await.map(|_| true);
                }
            }
            if !rule.whitelist.is_empty() {
                let ok = ctx
                    .remote
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .is_some_and(|ip| rule.whitelist.iter().any(|net| net.contains(&ip)));
                if !ok {
                    return respond(session, 403, "forbidden\n").await.map(|_| true);
                }
            }
            if let Some(redir) = &rule.redirect {
                let prefix = match &rule.kind {
                    crate::plan::PathKind::Prefix(prefix) => prefix.clone(),
                    _ => String::new(),
                };
                let (status, loc) = crate::plan::redirect_location(redir, &ctx.host, &ctx.path, &ctx.query, &prefix);
                return redirect(session, status, &loc).await.map(|_| true);
            }
            if let Some(auth) = &rule.auth {
                let header = session
                    .req_header()
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok());
                if !auth.check(header) {
                    let mut resp = ResponseHeader::build(StatusCode::UNAUTHORIZED, None)?;
                    resp.insert_header(
                        "WWW-Authenticate",
                        format!("Basic realm=\"{}\"", auth.realm),
                    )?;
                    session
                        .write_response_header(Box::new(resp), false)
                        .await?;
                    session
                        .write_response_body(Some(Bytes::from_static(b"unauthorized\n")), true)
                        .await?;
                    return Ok(true);
                }
            }
            // ctx.remote is the socket peer, or the fast engine's client on a handoff.
            let client = ctx.remote.parse().unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
            if !rule.limits.try_acquire(client) {
                return respond(session, 429, "too many requests\n").await.map(|_| true);
            }
            ctx.held_conn = true;
            if let Some(canary) = &rule.canary {
                ctx.use_canary = canary_selected(session, canary);
                if ctx.use_canary {
                    ctx.backend_id = canary.backend.clone();
                    ctx.service = canary.backend.clone();
                }
            }
            if let Some(affinity) = &rule.affinity {
                ctx.sticky = cookie_addr(session, &affinity.cookie);
            }
        }

        if wants_redirect(&plan, session, ctx) {
            let loc = https_location(&plan, &ctx.host, &ctx.path, &ctx.query);
            return redirect(session, 308, &loc).await.map(|_| true);
        }
        if let Some(rule) = path_rule(&plan, ctx) {
            if let Some(cors) = &rule.cors {
                if session.req_header().method == http::Method::OPTIONS {
                    let mut resp = ResponseHeader::build(StatusCode::NO_CONTENT, None)?;
                    apply_cors(&mut resp, cors)?;
                    session.write_response_header(Box::new(resp), true).await?;
                    return Ok(true);
                }
            }
        }
        if let Some(len) = content_length(session.req_header()) {
            if len > ctx.body_limit {
                return respond(session, 413, "payload too large\n").await.map(|_| true);
            }
        }
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(chunk) = body {
            ctx.body_bytes = ctx.body_bytes.saturating_add(chunk.len());
            if ctx.body_bytes > ctx.body_limit {
                return Err(Error::explain(
                    pingora::ErrorType::InvalidHTTPHeader,
                    "request body exceeds proxy-body-size",
                ));
            }
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let plan = self.plan.load();
        let handle = plan.backends.get(&ctx.backend_id).cloned().ok_or_else(|| {
            Error::explain(
                pingora::ErrorType::InternalError,
                format!("unknown backend {}", ctx.backend_id),
            )
        })?;
        let set = handle.set.load();
        let choice = choose_endpoint(&set, session, &ctx.tried, ctx.sticky).ok_or_else(|| {
            Error::explain(pingora::ErrorType::InternalError, "no healthy endpoint")
        })?;
        ctx.endpoint = Some(choice.index);
        ctx.addr = Some(choice.addr);
        if let Some(rule) = path_rule(&plan, ctx) {
            if let Some(affinity) = &rule.affinity {
                if ctx.sticky.is_none() {
                    ctx.set_cookie = Some(affinity.set_cookie(&choice.addr.to_string()));
                }
            }
        }
        let verify = path_rule(&plan, ctx).is_some_and(|rule| rule.proxy_ssl_verify);
        build_peer(
            choice.addr,
            set.protocol,
            ctx.connect_timeout,
            ctx.read_timeout,
            ctx.send_timeout,
            verify,
        )
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let plan = self.plan.load();
        let scheme = if is_https(session, ctx) {
            "https"
        } else {
            "http"
        };
        let port = if is_https(session, ctx) {
            plan.https_port.to_string()
        } else {
            "80".into()
        };
        let host = ctx.host.clone();
        header(upstream_request, "Host", &host)?;
        header(upstream_request, "X-Real-IP", &ctx.remote)?;
        let xff = session
            .req_header()
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(|prev| format!("{prev}, {}", ctx.remote))
            .unwrap_or_else(|| ctx.remote.clone());
        header(upstream_request, "X-Forwarded-For", &xff)?;
        header(upstream_request, "X-Forwarded-Host", &host)?;
        header(upstream_request, "X-Forwarded-Port", &port)?;
        header(upstream_request, "X-Forwarded-Proto", scheme)?;

        if let Some(rule) = path_rule(&plan, ctx) {
            // ingress-nginx does not pass basic-auth credentials to the upstream.
            if rule.auth.is_some() {
                upstream_request.remove_header("authorization");
            }
            for name in &rule.request_headers.remove {
                upstream_request.remove_header(name.as_str());
            }
            for (name, value) in &rule.request_headers.set {
                let name = name.clone();
                upstream_request.insert_header(name.clone(), value.as_str()).map_err(|err| {
                    Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("{name}: {err}"))
                })?;
            }
            for (name, value) in &rule.request_headers.add {
                let name = name.clone();
                upstream_request.append_header(name.clone(), value.as_str()).map_err(|err| {
                    Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("{name}: {err}"))
                })?;
            }
        }
        if let Some(rule) = path_rule(&plan, ctx) {
            if let Some(target) = &rule.rewrite {
                let path = apply_rewrite(target, &ctx.captures);
                let raw = if ctx.query.is_empty() {
                    path
                } else {
                    format!("{path}?{}", ctx.query)
                };
                let uri: http::Uri = raw
                    .parse()
                    .map_err(|_| Error::explain(pingora::ErrorType::InvalidHTTPHeader, "bad rewrite uri"))?;
                upstream_request.set_uri(uri);
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let plan = self.plan.load();
        if let Some(rule) = path_rule(&plan, ctx) {
            if let Some(cors) = &rule.cors {
                apply_cors(upstream_response, cors)?;
            }
        }
        if let Some(cookie) = &ctx.set_cookie {
            upstream_response.insert_header("set-cookie", cookie)?;
        }
        Ok(())
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        self.note_attempt(ctx, true);
        if self.should_retry(session, ctx, true) {
            e.set_retry(true);
        }
        e
    }

    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        let timeout = is_timeout(&e);
        self.note_attempt(ctx, timeout || is_connect_error(&e));
        let mut e = e.more_context(format!("Peer: {peer}"));
        if self.should_retry(session, ctx, timeout) {
            e.set_retry(true);
        } else if !session.req_header().method.is_idempotent() {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        e
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        let plan = self.plan.load();
        if let (Some(handle), Some(index)) = (plan.backends.get(&ctx.backend_id), ctx.endpoint) {
            let set = handle.set.load();
            if let Some(ep) = set.endpoints.get(index) {
                ep.inflight.fetch_sub(1, Ordering::Relaxed);
                if e.is_none() {
                    set.note_success(index);
                }
            }
        }
        if ctx.held_conn {
            if let Some(rule) = path_rule(&plan, ctx) {
                rule.limits.release();
            }
        }
        let status = response_status(session).unwrap_or(if e.is_some() { 502 } else { 0 });
        if status == 200 {
            if let Some(rule) = path_rule(&plan, ctx) {
                rule.requests_ok.inc();
            }
        } else {
            crate::metrics::record(
                &ctx.ingress,
                &ctx.namespace,
                &ctx.service,
                status,
                &ctx.path_label,
            );
        }
        if let Some(access) = &self.access {
            access.record(format!(
                "{} [{}] {} {} {} {}",
                ctx.remote,
                ctx.host,
                session.req_header().method,
                ctx.path,
                status,
                mono_ms()
            ));
        }
    }
}

impl IngressProxy {
    fn note_attempt(&self, ctx: &mut Ctx, count_failure: bool) {
        let Some(addr) = ctx.addr else {
            return;
        };
        ctx.tried.push(addr);
        if !count_failure {
            return;
        }
        let plan = self.plan.load();
        let Some(handle) = plan.backends.get(&ctx.backend_id) else {
            return;
        };
        let set = handle.set.load();
        if let Some(index) = ctx.endpoint {
            if set.endpoints.get(index).is_some_and(|ep| ep.addr == addr) {
                set.note_failure(index);
            }
        }
    }

    fn should_retry(&self, session: &Session, ctx: &Ctx, timeout: bool) -> bool {
        let plan = self.plan.load();
        let next = path_rule(&plan, ctx)
            .map(|r| r.next_upstream)
            .unwrap_or_default();
        let reason_ok = if timeout { next.timeout } else { next.error };
        if !reason_ok {
            return false;
        }
        let idem = session.req_header().method.is_idempotent();
        if !idem && !next.non_idempotent {
            return false;
        }
        let Some(handle) = plan.backends.get(&ctx.backend_id) else {
            return false;
        };
        let set = handle.set.load();
        next.allows(ctx.tried.len(), set.endpoints.len()) && set.endpoints.iter().any(|ep| !ctx.tried.contains(&ep.addr))
    }
}

fn path_rule<'a>(plan: &'a Plan, ctx: &Ctx) -> Option<&'a PathRule> {
    let idx = ctx.path_idx?;
    plan.hosts.get(ctx.host_idx)?.paths.get(idx)
}

fn fill_request(session: &Session, ctx: &mut Ctx) {
    let req = session.req_header();
    ctx.host = req
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| req.uri.authority().map(|a| a.as_str().to_string()))
        .unwrap_or_default();
    ctx.path = req.uri.path().to_string();
    ctx.query = req.uri.query().unwrap_or("").to_string();
    ctx.remote = client_ip(session)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "0.0.0.0".into());
}

fn client_ip(session: &Session) -> Option<std::net::IpAddr> {
    session.client_addr().and_then(|addr| addr.as_inet().map(|sock| sock.ip()))
}

fn header(req: &mut RequestHeader, name: &'static str, value: &str) -> Result<()> {
    req.insert_header(name, value)
        .map_err(|e| Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("{name}: {e}")))
}

fn connection_is_tls(session: &Session) -> bool {
    session
        .digest()
        .and_then(|d| d.ssl_digest.as_ref())
        .is_some()
}

/// The client's connection is HTTPS: TLS to Pingora, or TLS to the fast engine that handed
/// the request over.
fn is_https(session: &Session, ctx: &Ctx) -> bool {
    ctx.handoff_https || connection_is_tls(session)
}

fn wants_redirect(plan: &Plan, session: &Session, ctx: &Ctx) -> bool {
    if is_https(session, ctx) {
        return false;
    }
    let host_tls = plan.hosts.get(ctx.host_idx).is_some_and(|h| h.tls);
    if let Some(rule) = path_rule(plan, ctx) {
        if rule.force_ssl_redirect {
            return true;
        }
        if let Some(flag) = rule.ssl_redirect {
            return flag && host_tls;
        }
    }
    plan.ssl_redirect && host_tls
}

fn https_location(plan: &Plan, host: &str, path: &str, query: &str) -> String {
    let name = host.split(':').next().unwrap_or(host);
    let authority = if plan.https_port == 443 {
        name.to_string()
    } else {
        format!("{name}:{}", plan.https_port)
    };
    if query.is_empty() {
        format!("https://{authority}{path}")
    } else {
        format!("https://{authority}{path}?{query}")
    }
}

fn content_length(req: &RequestHeader) -> Option<usize> {
    req.headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

async fn respond(session: &mut Session, status: u16, body: &'static str) -> Result<()> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = ResponseHeader::build(code, None)?;
    resp.insert_header("content-type", "text/plain")?;
    session.write_response_header(Box::new(resp), false).await?;
    session
        .write_response_body(Some(Bytes::from_static(body.as_bytes())), true)
        .await?;
    Ok(())
}

async fn redirect(session: &mut Session, status: u16, location: &str) -> Result<()> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
    let mut resp = ResponseHeader::build(code, None)?;
    resp.insert_header("location", location)?;
    session.write_response_header(Box::new(resp), true).await?;
    Ok(())
}

fn apply_cors(resp: &mut ResponseHeader, cors: &crate::plan::Cors) -> Result<()> {
    resp.insert_header("access-control-allow-origin", &cors.allow_origin)?;
    resp.insert_header("access-control-allow-methods", &cors.allow_methods)?;
    resp.insert_header("access-control-allow-headers", &cors.allow_headers)?;
    if !cors.expose_headers.is_empty() {
        resp.insert_header("access-control-expose-headers", &cors.expose_headers)?;
    }
    resp.insert_header("access-control-max-age", &cors.max_age)?;
    if cors.allow_credentials {
        resp.insert_header("access-control-allow-credentials", "true")?;
    }
    Ok(())
}

fn canary_selected(session: &Session, canary: &crate::plan::Canary) -> bool {
    let header = canary
        .header
        .as_deref()
        .and_then(|name| session.req_header().headers.get(name))
        .and_then(|v| v.to_str().ok());
    canary.pick(header, crate::plan::Canary::roll)
}

fn cookie_addr(session: &Session, name: &str) -> Option<SocketAddr> {
    let raw = session
        .req_header()
        .headers
        .get("cookie")?
        .to_str()
        .ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim() == name {
            return v.trim().parse().ok();
        }
    }
    None
}

fn response_status(session: &Session) -> Option<u16> {
    session
        .response_written()
        .map(|resp| resp.status.as_u16())
}

fn is_timeout(err: &Error) -> bool {
    matches!(
        err.etype(),
        pingora::ErrorType::ConnectTimedout
            | pingora::ErrorType::ReadTimedout
            | pingora::ErrorType::WriteTimedout
    )
}

fn is_connect_error(err: &Error) -> bool {
    matches!(
        err.etype(),
        pingora::ErrorType::ConnectError
            | pingora::ErrorType::ConnectTimedout
            | pingora::ErrorType::ConnectProxyFailure
            | pingora::ErrorType::ConnectNoRoute
    )
}

pub fn reuse_handles(previous: &Plan, next: &mut Plan) {
    for (id, handle) in &mut next.backends {
        if let Some(old) = previous.backends.get(id) {
            let new_set = handle.set.load();
            let old_set = old.set.load();
            if same_addrs(&old_set, &new_set) {
                *handle = Arc::clone(old);
            } else {
                copy_health(&old_set, &new_set);
                old.set.store(Arc::clone(&new_set));
                *handle = Arc::clone(old);
            }
        }
    }
}

fn same_addrs(a: &crate::plan::BackendSet, b: &crate::plan::BackendSet) -> bool {
    a.endpoints.len() == b.endpoints.len()
        && a.endpoints
            .iter()
            .zip(b.endpoints.iter())
            .all(|(l, r)| l.addr == r.addr && l.weight == r.weight)
        && a.policy == b.policy
        && a.protocol == b.protocol
}

fn copy_health(old: &crate::plan::BackendSet, new: &crate::plan::BackendSet) {
    for ep in &new.endpoints {
        if let Some(prev) = old.endpoints.iter().find(|p| p.addr == ep.addr) {
            ep.fails
                .store(prev.fails.load(Ordering::Relaxed), Ordering::Relaxed);
            ep.down_until
                .store(prev.down_until.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

