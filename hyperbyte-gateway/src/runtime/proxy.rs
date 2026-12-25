use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::HttpPeer;
use pingora::protocols::Digest;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::Error;
use pingora::Result;

use crate::metrics::{self, Outcome};
use crate::plan::{
    apply_rewrite, https_location, match_on, mono_ms, weigh, BasicAuth, ClientCert, ExternalAuth, HostClientAuth, InFlight, LimitSlot,
    Limits, PathRule, Plan, Refusal, RequestVars, Shown, Verdict, Via, CERT_HEADERS,
};
use crate::runtime::external_auth::{self, Patience, Said};
use crate::runtime::log::AccessLog;
use crate::runtime::upstream::{build_peer, choose_endpoint};

pub struct IngressProxy {
    pub plan: Arc<ArcSwap<Plan>>,
    pub access: Option<AccessLog>,
}

pub struct Ctx {
    /// The plan this request was matched on, used to its end: `host_idx` and `path_idx`
    /// mean nothing in a newer one.
    plan: Arc<Plan>,
    /// The fast engine handed this request over from an HTTPS connection.
    handoff_https: bool,
    matched: bool,
    host_idx: usize,
    path_idx: Option<usize>,
    backend_id: String,
    addr: Option<SocketAddr>,
    tried: Vec<SocketAddr>,
    captures: Vec<String>,
    remote: String,
    host: String,
    /// What the backend is told about how the client came.
    from: Option<crate::plan::Origin>,
    /// What is known of the client's certificate, on a host that asks for one.
    cert: Option<Arc<Shown>>,
    /// What the service at `auth-url` wants the backend and the client to know.
    auth_headers: Vec<(http::HeaderName, Option<http::HeaderValue>)>,
    auth_cookies: Vec<http::HeaderValue>,
    /// For a request that brought none.
    request_id: Option<crate::plan::RequestId>,
    path: String,
    query: String,
    use_canary: bool,
    sticky: Option<SocketAddr>,
    set_cookie: Option<String>,
    /// Held for its `Drop`: the request's place under `limit-connections`.
    _limit: Option<LimitSlot>,
    /// Held for its `Drop`: the request counted against its endpoint.
    _inflight: Option<InFlight>,
    body_bytes: usize,
    body_limit: usize,
    connect_timeout: Duration,
    read_timeout: Duration,
    send_timeout: Duration,
    started: Instant,
    /// When the first backend was tried, and how long until a response head came.
    sent_at: Option<Instant>,
    header_took: Option<Duration>,
}

impl Ctx {
    fn new(plan: Arc<Plan>) -> Self {
        Self {
            plan,
            handoff_https: false,
            matched: false,
            host_idx: 0,
            path_idx: None,
            backend_id: String::new(),
            addr: None,
            tried: Vec::new(),
            captures: Vec::new(),
            remote: String::new(),
            host: String::new(),
            from: None,
            cert: None,
            auth_headers: Vec::new(),
            auth_cookies: Vec::new(),
            request_id: None,
            path: String::new(),
            query: String::new(),
            use_canary: false,
            sticky: None,
            set_cookie: None,
            _limit: None,
            _inflight: None,
            body_bytes: 0,
            body_limit: 1024 * 1024,
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
            send_timeout: Duration::from_secs(60),
            started: Instant::now(),
            sent_at: None,
            header_took: None,
        }
    }
}

#[async_trait]
impl ProxyHttp for IngressProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        // Pingora calls this once the request head has been read.
        Ctx::new(self.plan.load_full())
    }

    fn init_downstream_modules(&self, _modules: &mut pingora::modules::http::HttpModules) {}

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let plan = Arc::clone(&ctx.plan);
        session.as_downstream_mut().set_write_timeout(Some(plan.client_send_timeout));
        join_cookies(session.req_header_mut());
        let target_ok = settle_target(session.req_header_mut())?;
        fill_request(session, ctx);
        let brings = Brings::among(&session.req_header().headers);
        let mut peer = client_ip(session);
        // The port-80 engine hands requests over a local Unix socket and names the client
        // in X-Hb-Client-Addr. Only that socket is trusted; everyone else's copy is dropped.
        let from_handoff = session.downstream_session.server_addr().is_some_and(|addr| addr.as_unix().is_some());
        let mut decided_canary = None;
        let mut admitted = false;
        if from_handoff {
            admitted = session.req_header().headers.contains_key("x-hb-admitted");
            decided_canary = session.req_header().headers.get("x-hb-canary").map(|v| v.as_bytes() == b"1");
            if let Some(ip) = session
                .req_header()
                .headers
                .get("x-hb-client-addr")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
            {
                peer = Some(ip);
            }
            ctx.handoff_https =
                session.req_header().headers.get("x-hb-forwarded-proto").is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
        }
        let asked_port = if from_handoff {
            session.req_header().headers.get("x-hb-port").and_then(|v| v.to_str().ok()?.parse().ok())
        } else {
            let port = session.downstream_session.server_addr().and_then(|addr| Some(addr.as_inet()?.port()));
            port.filter(|port| plan.real_ip.proxy_protocol && *port != 0)
        };
        // Judged by the engine that has the connection.
        let handed_cert = if from_handoff && brings.hb { shown_in(&session.req_header().headers) } else { None };
        find_origin(session, ctx, peer, asked_port, &brings);
        if brings.hb {
            drop_headers(session.req_header_mut(), |name| name.starts_with("x-hb-"));
        }
        if brings.original {
            for name in ["x-original-forwarded-for", "x-original-forwarded-host"] {
                session.req_header_mut().remove_header(name);
            }
        }
        if session.req_header().method == http::Method::TRACE {
            return respond(session, 405, "method not allowed\n").await.map(|_| true);
        }
        if !target_ok {
            return respond(session, 400, "bad request\n").await.map(|_| true);
        }
        if let Some((status, body)) = too_large(session.req_header()) {
            return respond(session, status, body).await.map(|_| true);
        }
        // Many programs take `Proxy` for the HTTP_PROXY variable (httpoxy).
        if brings.proxy {
            session.req_header_mut().remove_header("proxy");
        }
        drop_odd_headers(session.req_header_mut(), plan.underscores_in_headers);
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

        if !plan.blocked.is_empty() {
            let headers = &session.req_header().headers;
            if plan.blocked.stops(client(ctx), |name| headers.get(name)?.to_str().ok()) {
                return respond(session, 403, "forbidden\n").await.map(|_| true);
            }
        }
        let headers: Vec<(&str, &str)> =
            session.req_header().headers.iter().filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?))).collect();
        let gateway = session
            .downstream_session
            .server_addr()
            .and_then(|addr| addr.as_inet().map(|sock| sock.ip().to_canonical()))
            .and_then(|ip| plan.gateway_for(ip));
        if let Some(location) = ctx.from.as_ref().and_then(|from| plan.other_www(&ctx.host, from, &raw_target(session))) {
            return redirect(session, ctx, plan.redirect_code, &location).await.map(|_| true);
        }
        let Some(found) = match_on(&plan, gateway, &ctx.host, &ctx.path, &headers) else {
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

        let client_auth = plan.hosts.get(ctx.host_idx).and_then(|host| host.client_auth.as_ref());
        if let Some(auth) = client_auth.filter(|_| is_https(session, ctx)) {
            let judged = if from_handoff {
                // Without a word on it, the other engine did not know yet that it matters.
                handed_cert.ok_or(Refusal::Misdirected)
            } else {
                let digest = session.digest().and_then(|digest| digest.ssl_digest.as_ref());
                let conn = digest.and_then(|ssl| ssl.extension.get::<ClientCert>());
                auth.judge(conn, conn.is_some_and(|conn| plan.find_host(&conn.sni) == Some(ctx.host_idx)))
            };
            match judged {
                Ok(shown) => ctx.cert = Some(shown),
                Err(refusal) => return refuse_cert(session, ctx, auth, refusal).await.map(|_| true),
            }
        }

        let rule = path_rule(&plan, ctx);
        if let Some(rule) = rule {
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
            // Same order as the fast engine's `dispatch`.
            if rule.denied {
                return refuse(session, ctx, 503, "service unavailable\n").await.map(|_| true);
            }
            if let Some(root) = rule.app_root.as_deref() {
                if ctx.path == "/" {
                    // nginx's `rewrite ... redirect` answers with an absolute URL.
                    let scheme = if is_https(session, ctx) { "https" } else { "http" };
                    let loc = format!("{scheme}://{}{root}", ctx.host);
                    return redirect(session, ctx, 302, &loc).await.map(|_| true);
                }
            }
            if let Some(cors) = &rule.cors {
                let origin = origin(session);
                if session.req_header().method == http::Method::OPTIONS && cors.allowed(origin.as_deref()).is_some() {
                    let mut resp = ResponseHeader::build(StatusCode::NO_CONTENT, None)?;
                    add_ours(&mut resp, session, ctx)?;
                    session.write_response_header(Box::new(resp), true).await?;
                    return Ok(true);
                }
            }
            if let Some(elsewhere) = &rule.elsewhere {
                let to = with_vars(session, ctx, |vars| elsewhere.location(vars));
                return redirect(session, ctx, elsewhere.status, &to).await.map(|_| true);
            }
            if wants_redirect(&plan, ctx) {
                let loc = https_location(&plan, forwarded_host(ctx), &raw_target(session));
                return redirect(session, ctx, plan.redirect_code, &loc).await.map(|_| true);
            }
            if let Some(auth) = client_auth.filter(|_| !is_https(session, ctx)) {
                match auth.judge_cleartext(rule.open) {
                    Ok(shown) => ctx.cert = Some(shown),
                    Err(refusal) => return refuse_cert(session, ctx, auth, refusal).await.map(|_| true),
                }
            }
            if !admitted {
                let Some(slot) = rule.limits.acquire(client(ctx)) else {
                    return refuse(session, ctx, 429, "too many requests\n").await.map(|_| true);
                };
                ctx._limit = Some(slot);
            }
            let address = crate::plan::address(&rule.denylist, &rule.whitelist, client(ctx));
            // Whoever has a password to give is not turned away for the address alone.
            if address == Some(false) && (!rule.satisfy_any || (rule.auth.is_none() && rule.external.is_none())) {
                return refuse(session, ctx, 403, "forbidden\n").await.map(|_| true);
            }
            if let Some(redir) = &rule.redirect {
                let prefix = match &rule.kind {
                    crate::plan::PathKind::Prefix(prefix) => prefix.clone(),
                    _ => String::new(),
                };
                let (status, loc) = crate::plan::redirect_location(redir, &ctx.host, session.req_header().uri.path(), &ctx.query, &prefix);
                return redirect(session, ctx, status, &loc).await.map(|_| true);
            }
            if too_long(session, ctx) {
                return refuse(session, ctx, 413, "payload too large\n").await.map(|_| true);
            }
            if !let_in(session, ctx, rule, address).await? {
                return Ok(true);
            }
            if let Some(canary) = &rule.canary {
                ctx.use_canary = decided_canary.unwrap_or_else(|| canary_selected(session, canary));
                if ctx.use_canary {
                    ctx.backend_id = canary.backend.clone();
                }
            }
            if let Some(affinity) = &rule.affinity {
                ctx.sticky = cookie_addr(session, &affinity.cookie);
            }
        }

        if plan.backends.get(&ctx.backend_id).is_some_and(|handle| handle.set.load().refuses()) {
            return refuse(session, ctx, 500, "no backend\n").await.map(|_| true);
        }
        let elsewhere =
            path_rule(&plan, ctx).and_then(|rule| crate::plan::rewrite_redirect(rule.rewrite.as_deref()?, &ctx.captures, &ctx.query));
        if let Some(location) = elsewhere {
            return redirect(session, ctx, 302, &location).await.map(|_| true);
        }
        if too_long(session, ctx) {
            return refuse(session, ctx, 413, "payload too large\n").await.map(|_| true);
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
                return Err(Error::explain(pingora::ErrorType::HTTPStatus(413), "request body exceeds proxy-body-size"));
            }
        }
        Ok(())
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<Box<HttpPeer>> {
        // Each attempt sends the body from the start.
        ctx.body_bytes = 0;
        let plan = Arc::clone(&ctx.plan);
        let handle = plan
            .backends
            .get(&ctx.backend_id)
            .cloned()
            .ok_or_else(|| Error::explain(pingora::ErrorType::InternalError, format!("unknown backend {}", ctx.backend_id)))?;
        let set = handle.set.load();
        let choice = choose_endpoint(&set, hash_of(&set, session, ctx).as_deref(), &ctx.tried, ctx.sticky).ok_or_else(|| {
            Error::explain(pingora::ErrorType::HTTPStatus(if set.endpoints.is_empty() { 503 } else { 502 }), "no endpoint left to try")
        })?;
        ctx.addr = Some(choice.addr);
        ctx.sent_at.get_or_insert_with(Instant::now);
        ctx._inflight = choice.inflight;
        if let Some(rule) = path_rule(&plan, ctx) {
            if let Some(affinity) = &rule.affinity {
                // Also when the endpoint in the cookie is gone: the client settles on this one.
                if ctx.sticky != Some(choice.addr) {
                    ctx.set_cookie = Some(affinity.set_cookie(&choice.addr.to_string(), is_https(session, ctx)));
                }
            }
        }
        let verify = path_rule(&plan, ctx).is_some_and(|rule| rule.proxy_ssl_verify);
        build_peer(choice.addr, set.protocol, ctx.connect_timeout, ctx.read_timeout, ctx.send_timeout, verify)
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let plan = &ctx.plan;
        let Some(from) = &ctx.from else {
            return Err(Error::explain(pingora::ErrorType::InternalError, "no origin"));
        };
        // Each value is made once, however many headers it goes into.
        let (host, ip) = (header_value("Host", forwarded_host(ctx))?, header_value("X-Real-IP", &ctx.remote)?);
        let scheme = match &from.scheme {
            std::borrow::Cow::Borrowed(scheme) => http::HeaderValue::from_static(scheme),
            std::borrow::Cow::Owned(scheme) => header_value("X-Forwarded-Proto", scheme)?,
        };
        let port = match &from.port {
            std::borrow::Cow::Borrowed(port) => http::HeaderValue::from_static(port),
            std::borrow::Cow::Owned(port) => header_value("X-Forwarded-Port", port)?,
        };
        if let Some(id) = &ctx.request_id {
            header(upstream_request, "X-Request-ID", id.as_str())?;
        }
        match &from.forwarded_for {
            Some(list) => header(upstream_request, "X-Forwarded-For", list)?,
            // The client's own value is replaced, not extended: backends would trust it.
            None => upstream_request.insert_header("X-Forwarded-For", ip.clone())?,
        }
        upstream_request.insert_header("X-Real-IP", ip)?;
        upstream_request.insert_header("Host", host.clone())?;
        upstream_request.insert_header("X-Forwarded-Host", host)?;
        upstream_request.insert_header("X-Forwarded-Port", port)?;
        // X-Scheme and X-Forwarded-Scheme are ingress-nginx's own names for it, which
        // applications behind it trust.
        upstream_request.insert_header("X-Forwarded-Proto", scheme.clone())?;
        upstream_request.insert_header("X-Forwarded-Scheme", scheme.clone())?;
        upstream_request.insert_header("X-Scheme", scheme)?;
        for (name, value) in [("X-Original-Forwarded-For", &from.original_for), ("X-Original-Forwarded-Host", &from.original_host)] {
            if let Some(value) = value {
                header(upstream_request, name, value)?;
            }
        }
        if plan.backends.get(&ctx.backend_id).is_some_and(|handle| handle.set.load().protocol.h2()) {
            // gRPC asks for it, and it is lost on the way from an HTTP/1.1 client.
            header(upstream_request, "TE", "trailers")?;
        }

        if let Some(shown) = &ctx.cert {
            tell_of_cert(upstream_request, shown)?;
        }
        if let Some(rule) = path_rule(plan, ctx) {
            // ingress-nginx does not pass basic-auth credentials to the upstream.
            if rule.auth.is_some() {
                upstream_request.remove_header("authorization");
            }
            for (name, value) in &ctx.auth_headers {
                match value {
                    Some(value) => upstream_request.insert_header(name.clone(), value.clone())?,
                    // Only the service may say it.
                    None => drop(upstream_request.remove_header(name)),
                }
            }
            for name in &rule.request_headers.remove {
                upstream_request.remove_header(name.as_str());
            }
            for (name, value) in &rule.request_headers.set {
                let name = name.clone();
                upstream_request
                    .insert_header(name.clone(), value.as_str())
                    .map_err(|err| Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("{name}: {err}")))?;
            }
            for (name, value) in &rule.request_headers.add {
                let name = name.clone();
                upstream_request
                    .append_header(name.clone(), value.as_str())
                    .map_err(|err| Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("{name}: {err}")))?;
            }
        }
        if let Some(rule) = path_rule(plan, ctx) {
            if let Some(target) = &rule.rewrite {
                let raw = apply_rewrite(target, &ctx.captures, &ctx.query);
                let uri: http::Uri = raw.parse().map_err(|_| Error::explain(pingora::ErrorType::InvalidHTTPHeader, "bad rewrite uri"))?;
                upstream_request.set_uri(uri);
            }
        }
        Ok(())
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        _fd: std::os::unix::io::RawFd,
        _digest: Option<&Digest>,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        if reused { &metrics::PINGORA_UPSTREAM_REUSED } else { &metrics::PINGORA_UPSTREAM_NEW }.inc();
        Ok(())
    }

    async fn upstream_response_filter(&self, session: &mut Session, response: &mut ResponseHeader, ctx: &mut Self::CTX) -> Result<()> {
        let rule = path_rule(&ctx.plan, ctx);
        let limit = rule.and_then(|r| r.proxy_buffer_size).unwrap_or(ctx.plan.proxy_buffer_size);
        let retry = rule.is_some_and(|r| r.next_upstream.status(response.status.as_u16()));
        if head_size(response) > limit {
            let what = format!("a response head of more than {limit} bytes (proxy-buffer-size)");
            return Err(Error::explain(pingora::ErrorType::InvalidHTTPHeader, what).into_up());
        }
        if !retry || session.as_ref().retry_buffer_truncated() {
            return Ok(());
        }
        self.note_attempt(ctx, false);
        if self.should_retry(session, ctx, true, true) {
            return Err(Error::explain(ELSEWHERE, format!("status {}", response.status)));
        }
        // Nobody is left to ask, so this answer it is.
        ctx.tried.pop();
        Ok(())
    }

    async fn response_filter(&self, session: &mut Session, upstream_response: &mut ResponseHeader, ctx: &mut Self::CTX) -> Result<()> {
        ctx.header_took = ctx.header_took.or(ctx.sent_at.map(|at| at.elapsed()));
        add_ours(upstream_response, session, ctx)?;
        if let Some(cookie) = &ctx.set_cookie {
            upstream_response.append_header("set-cookie", cookie)?;
        }
        Ok(())
    }

    fn fail_to_connect(&self, session: &mut Session, _peer: &HttpPeer, ctx: &mut Self::CTX, mut e: Box<Error>) -> Box<Error> {
        self.note_attempt(ctx, true);
        if is_timeout(&e) { &metrics::UPSTREAM_TIMEOUTS } else { &metrics::UPSTREAM_ERRORS }.inc();
        // Pingora marks some of these for a retry itself; `proxy-next-upstream` decides.
        let retry = self.should_retry(session, ctx, reason_to_retry(&e, ctx), false);
        if retry {
            metrics::UPSTREAM_RETRIES.inc();
        }
        e.set_retry(retry);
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
        if *e.etype() == ELSEWHERE {
            metrics::UPSTREAM_RETRIES.inc();
            let mut e = e;
            e.set_retry(true);
            return e;
        }
        if *e.esource() == pingora::ErrorSource::Downstream {
            // The client left, or fell silent. That says nothing about the backend.
            self.note_attempt(ctx, false);
            let mut e = e;
            e.set_retry(false);
            return e;
        }
        let timeout = is_timeout(&e);
        self.note_attempt(ctx, timeout || is_connect_error(&e));
        if *e.esource() == pingora::ErrorSource::Upstream && ctx.header_took.is_none() && !client_reused {
            if timeout { &metrics::UPSTREAM_TIMEOUTS } else { &metrics::UPSTREAM_ERRORS }.inc();
        }
        let mut e = e.more_context(format!("Peer: {peer}"));
        if session.as_ref().retry_buffer_truncated() || session.response_written().is_some() {
            // Pingora no longer has the start of the body: another backend would get the
            // rest of it and take that for the whole. Or the client has some of the answer,
            // and would get another backend's as the rest of it.
            e.set_retry(false);
        } else if self.should_retry(session, ctx, reason_to_retry(&e, ctx), true) {
            metrics::UPSTREAM_RETRIES.inc();
            e.set_retry(true);
        } else if !session.req_header().method.is_idempotent() {
            e.set_retry(false);
        } else {
            // The backend had closed a kept-alive connection: that says nothing about the
            // endpoint, so it may be tried again.
            e.retry.decide_reuse(client_reused);
            if client_reused {
                ctx.tried.retain(|tried| Some(*tried) != ctx.addr);
            }
        }
        e
    }

    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, ctx: &mut Self::CTX) -> FailToProxy {
        use pingora::{ErrorSource, ErrorType};
        let code = match (e.etype(), e.esource()) {
            (ErrorType::HTTPStatus(code), _) => *code,
            // The client is gone.
            (ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed, ErrorSource::Downstream) => 0,
            (ErrorType::ReadTimedout, ErrorSource::Downstream) => 408,
            (_, ErrorSource::Downstream) => 400,
            // As the HTTP/1 engine answers, and nginx.
            _ if is_timeout(e) => 504,
            _ if ctx.sent_at.is_some() => 502,
            _ => 500,
        };
        // Too late once a response has begun.
        if code > 0 && session.response_written().is_none() {
            let body = match code {
                413 => "payload too large\n",
                503 => "no backend\n",
                504 => "gateway timeout\n",
                400 => "bad request\n",
                408 => "request timeout\n",
                _ => "bad gateway\n",
            };
            if let Err(err) = refuse(session, ctx, code, body).await {
                log::debug!("error response to {}: {err}", ctx.remote);
            }
        }
        FailToProxy { error_code: code, can_reuse_downstream: false }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        let plan = &ctx.plan;
        if let (None, Some(handle), Some(addr)) = (e, plan.backends.get(&ctx.backend_id), ctx.addr) {
            // Membership may have changed since: the index would name another endpoint.
            let set = handle.set.load();
            if let Some(index) = set.endpoints.iter().position(|ep| ep.addr == addr) {
                set.note_success(index);
            }
        }
        let status = response_status(session).unwrap_or(match e {
            Some(e) if *e.esource() == pingora::ErrorSource::Downstream => 499,
            Some(_) => 502,
            None => 0,
        });
        let rule = path_rule(plan, ctx);
        let canary = rule.and_then(|r| r.canary.as_ref()).filter(|_| ctx.use_canary);
        let route = canary.map(|c| &c.metrics).or(rule.map(|r| &r.metrics)).unwrap_or(metrics::unmatched());
        if ctx.sent_at.is_some() {
            route.record(Outcome {
                status,
                took: ctx.started.elapsed(),
                header_took: ctx.header_took,
                bytes_in: session.as_downstream().body_bytes_read() as u64,
                bytes_out: session.as_downstream().body_bytes_sent() as u64,
            });
        } else {
            route.count(status);
        }
        if let Some(access) = &self.access {
            access.record(format!(
                "{} [{}] {} {} {} {}",
                ctx.remote,
                ctx.host,
                session.req_header().method,
                session.req_header().uri.path(),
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
        let Some(handle) = ctx.plan.backends.get(&ctx.backend_id) else {
            return;
        };
        let set = handle.set.load();
        if let Some(index) = set.endpoints.iter().position(|ep| ep.addr == addr) {
            set.note_failure(index);
        }
    }

    /// `sent`: the backend may have some of the request. As in nginx, only then does it matter
    /// whether the request can be repeated.
    fn should_retry(&self, session: &Session, ctx: &Ctx, reason_ok: bool, sent: bool) -> bool {
        let plan = &ctx.plan;
        let next = path_rule(plan, ctx).map(|r| r.next_upstream).unwrap_or_default();
        if !reason_ok {
            return false;
        }
        let idem = session.req_header().method.is_idempotent();
        if sent && !idem && !next.non_idempotent {
            return false;
        }
        let Some(handle) = plan.backends.get(&ctx.backend_id) else {
            return false;
        };
        let set = handle.set.load();
        next.allows(ctx.tried.len(), set.endpoints.len()) && set.endpoints.iter().any(|ep| !ctx.tried.contains(&ep.addr))
    }
}

/// Hold the client against the route's address lists, password and outside service. False when
/// it has been told that it may not in.
async fn let_in(session: &mut Session, ctx: &mut Ctx, rule: &PathRule, address: Option<bool>) -> Result<bool> {
    let settled = rule.satisfy_any && address == Some(true);
    let mut password = None;
    if let Some(auth) = rule.auth.as_ref().filter(|_| !settled) {
        let header = session.req_header().headers.get("authorization").and_then(|v| v.to_str().ok());
        password = match auth.check_quick(header) {
            Some(allowed) => Some(allowed),
            None => match check_slowly(auth, header).await {
                Some(allowed) => Some(allowed),
                None => return refuse(session, ctx, 503, "service unavailable\n").await.map(|_| false),
            },
        };
    }
    let basic = |realm: &str| http::HeaderValue::from_str(&format!("Basic realm=\"{realm}\"")).into_iter().collect::<Vec<_>>();
    // Not to a client that gave the right one: it would be asked for it again and again.
    let challenge = rule.auth.as_ref().filter(|_| password == Some(false)).map(|auth| basic(&auth.realm)).unwrap_or_default();
    match weigh(rule.satisfy_any, address, password, rule.external.is_some()) {
        Verdict::In => {
            // The service was not asked, and nobody else may speak for it.
            ctx.auth_headers = rule.external.iter().flat_map(|e| &e.response_headers).map(|name| (name.clone(), None)).collect();
            return Ok(true);
        }
        Verdict::Forbidden => refuse(session, ctx, 403, "forbidden\n").await?,
        Verdict::Unauthorized => unauthorized(session, ctx, rule, challenge, Vec::new()).await?,
        Verdict::Ask => {
            let Some(external) = &rule.external else {
                return refuse(session, ctx, 500, "internal server error\n").await.map(|_| false);
            };
            match ask_service(session, ctx, external).await {
                Said::Yes { cookies, headers } => {
                    (ctx.auth_cookies, ctx.auth_headers) = (cookies, headers);
                    return Ok(true);
                }
                // With `satisfy: any` a password would do as well.
                Said::Unauthorized { cookies, challenge: theirs } => {
                    let challenge = if theirs.is_empty() { challenge } else { theirs };
                    unauthorized(session, ctx, rule, challenge, cookies).await?;
                }
                Said::Forbidden { .. } if password == Some(false) => unauthorized(session, ctx, rule, challenge, Vec::new()).await?,
                Said::Forbidden { cookies } => {
                    ctx.auth_cookies = cookies;
                    refuse(session, ctx, 403, "forbidden\n").await?;
                }
                Said::Broken(why) => {
                    log::warn!("auth-url of {}/{}: {why}", rule.namespace, rule.ingress);
                    refuse(session, ctx, 500, "internal server error\n").await?;
                }
            }
        }
    }
    Ok(false)
}

/// 401, or the way to the sign-in page.
async fn unauthorized(
    session: &mut Session,
    ctx: &mut Ctx,
    rule: &PathRule,
    challenge: Vec<http::HeaderValue>,
    cookies: Vec<http::HeaderValue>,
) -> Result<()> {
    let signin = rule.external.as_ref().and_then(|external| with_vars(session, ctx, |vars| external.signin_location(vars)));
    ctx.auth_cookies = cookies;
    if let Some(page) = signin {
        return redirect(session, ctx, 302, &page).await;
    }
    const BODY: &[u8] = b"unauthorized\n";
    let mut resp = ResponseHeader::build(StatusCode::UNAUTHORIZED, None)?;
    resp.insert_header("content-type", "text/plain")?;
    resp.insert_header("content-length", BODY.len())?;
    add_ours(&mut resp, session, ctx)?;
    for value in challenge {
        resp.append_header("WWW-Authenticate", value)?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from_static(BODY)), true).await?;
    Ok(())
}

async fn ask_service(session: &Session, ctx: &Ctx, external: &ExternalAuth) -> Said {
    let Some(from) = &ctx.from else {
        return Said::Broken("no origin".into());
    };
    let req = session.req_header();
    let (target, scheme) = (raw_target(session), if is_https(session, ctx) { "https" } else { "http" });
    let (url, redirect) = with_vars(session, ctx, |vars| (external.service_for(vars), external.redirect.as_ref().map(|to| to.text(vars))));
    let Some(url) = url else {
        return Said::Broken("the request's Host is no host".into());
    };
    let id = ctx.request_id.as_ref().map(|id| id.as_str()).or_else(|| req.headers.get("x-request-id")?.to_str().ok());
    let original = format!("{scheme}://{}{target}", ctx.host);
    let mut about = vec![
        ("X-Request-ID", id.unwrap_or("")),
        ("X-Original-URL", original.as_str()),
        ("X-Original-Method", req.method.as_str()),
        ("X-Sent-From", "nginx-ingress-controller"),
        ("X-Real-IP", ctx.remote.as_str()),
        ("X-Forwarded-For", from.forwarded_for.as_deref().unwrap_or(&ctx.remote)),
        ("X-Auth-Request-Redirect", redirect.as_deref().unwrap_or(&target)),
    ];
    if external.method.is_some() {
        about.extend([("X-Original-URI", target.as_str()), ("X-Scheme", &*from.scheme)]);
    }
    if let Some(shown) = &ctx.cert {
        about.extend(shown.values().map(|(at, value)| (CERT_HEADERS[at], value)));
    }
    let patience = Patience { connect: ctx.connect_timeout, read: ctx.read_timeout, send: ctx.send_timeout };
    external_auth::ask(external, &url, req, &about, patience, ctx.plan.local_services).await
}

/// `use_them` gets the request as nginx variables.
fn with_vars<T>(session: &Session, ctx: &Ctx, use_them: impl FnOnce(&RequestVars<'_>) -> T) -> T {
    let req = session.req_header();
    let headers: Vec<(&str, &str)> = req.headers.iter().filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?))).collect();
    use_them(&RequestVars {
        target: &raw_target(session),
        path: &ctx.path,
        query: &ctx.query,
        host: &ctx.host,
        client: &ctx.remote,
        secure: is_https(session, ctx),
        pass_scheme: ctx.from.as_ref().map_or("http", |from| &*from.scheme),
        best_host: forwarded_host(ctx),
        method: req.method.as_str(),
        headers: &headers,
        captures: &ctx.captures,
    })
}

/// What the HTTP/1 engine found out about the client's certificate.
fn shown_in(headers: &http::HeaderMap) -> Option<Arc<Shown>> {
    let [verify, subject, issuer, pem] =
        crate::runtime::h1::dispatch::HANDED_OVER.map(|name| Some(headers.get(name)?.to_str().ok()?.to_string()));
    Some(Arc::new(Shown { verify: verify?, subject: subject.unwrap_or_default(), issuer: issuer.unwrap_or_default(), pem }))
}

fn tell_of_cert(req: &mut RequestHeader, shown: &Shown) -> Result<()> {
    for name in CERT_HEADERS {
        req.remove_header(name);
    }
    for (at, value) in shown.values() {
        header(req, CERT_HEADERS[at], value)?;
    }
    Ok(())
}

async fn refuse_cert(session: &mut Session, ctx: &Ctx, auth: &HostClientAuth, refusal: Refusal) -> Result<()> {
    if let Some(page) = auth.error_page(refusal) {
        return redirect(session, ctx, 302, page).await;
    }
    let (status, body) = refusal.answer();
    refuse(session, ctx, status, body).await
}

fn client(ctx: &Ctx) -> std::net::IpAddr {
    ctx.remote.parse().unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]))
}

/// Path and query as the client sent them.
fn raw_target(session: &Session) -> String {
    session.req_header().uri.path_and_query().map_or("/", |pq| pq.as_str()).to_string()
}

/// Check a bcrypt password off the event loop, a few at a time so guesses cannot take the
/// whole machine. `None` when no turn came up in time.
async fn check_slowly(auth: &Arc<BasicAuth>, header: Option<&str>) -> Option<bool> {
    static TURNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let turn = tokio::time::timeout(Duration::from_secs(10), TURNS.acquire()).await.ok()?.ok()?;
    let (auth, header) = (Arc::clone(auth), header.map(str::to_string));
    // The turn moves into the task: it ends with the hash, not with the client.
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        auth.check(header.as_deref())
    })
    .await
    .ok()
}

fn path_rule<'a>(plan: &'a Plan, ctx: &Ctx) -> Option<&'a PathRule> {
    let idx = ctx.path_idx?;
    plan.hosts.get(ctx.host_idx)?.paths.get(idx)
}

/// Accept the targets the HTTP/1 engine accepts: a path, or a whole URL whose authority
/// replaces `Host`, which the backend then gets as a path. HTTP/1.1 also needs a host.
/// False when the request is to be refused.
fn settle_target(req: &mut RequestHeader) -> Result<bool> {
    if req.version > http::Version::HTTP_11 {
        // Not `uri.path()`: that is "/" for a target of "?x=1".
        return Ok(req.raw_path().starts_with(b"/"));
    }
    let Ok(raw) = std::str::from_utf8(req.raw_path()).map(str::to_string) else {
        return Ok(false);
    };
    let (host, target) = crate::runtime::h1::framing::split_absolute(&raw);
    if !target.starts_with('/') {
        return Ok(false);
    }
    if let Some(host) = host {
        req.set_raw_path(target.as_bytes())?;
        header(req, "host", host)?;
    }
    Ok(req.version != http::Version::HTTP_11 || req.headers.contains_key("host"))
}

/// The HTTP/1 engine's limits, which are nginx's, for HTTP/2.
fn too_large(req: &RequestHeader) -> Option<(u16, &'static str)> {
    use crate::runtime::h1::framing::{MAX_HEADER_BLOCK, MAX_LINE};
    if req.uri.path_and_query().is_some_and(|pq| pq.as_str().len() > MAX_LINE) {
        return Some((414, "request-uri too large\n"));
    }
    // A name, a colon, a space and a value, as they would be on the wire.
    let lines = || req.headers.iter().map(|(name, value)| name.as_str().len() + value.len() + 4);
    (lines().any(|line| line > MAX_LINE) || lines().sum::<usize>() > MAX_HEADER_BLOCK).then_some((400, "bad request\n"))
}

/// See [`crate::plan::forwards_header`].
fn drop_odd_headers(req: &mut RequestHeader, underscores: bool) {
    drop_headers(req, |name| !crate::plan::forwards_header(name, underscores));
}

fn drop_headers(req: &mut RequestHeader, which: impl Fn(&str) -> bool) {
    let names: Vec<http::HeaderName> = req.headers.keys().filter(|name| which(name.as_str())).cloned().collect();
    for name in names {
        req.remove_header(&name);
    }
}

/// HTTP/2 clients may split `Cookie` into several fields; RFC 9113 has a proxy join them
/// for HTTP/1.1, where applications expect one.
fn join_cookies(req: &mut RequestHeader) {
    let crumbs: Vec<&[u8]> = req.headers.get_all("cookie").iter().map(|v| v.as_bytes()).collect();
    if crumbs.len() < 2 {
        return;
    }
    let joined = crumbs.join(&b"; "[..]);
    if let Err(err) = http::HeaderValue::from_bytes(&joined)
        .map_err(|e| e.to_string())
        .and_then(|v| req.insert_header("cookie", v).map_err(|e| e.to_string()))
    {
        log::debug!("joining cookies: {err}");
    }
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
}

/// What a request has among its headers, from one look at all of them.
#[derive(Default)]
struct Brings {
    /// Names that only the handoff socket may use.
    hb: bool,
    forwarded: bool,
    /// `X-Original-Forwarded-*`, which are for the gateway to say.
    original: bool,
    id: bool,
    proxy: bool,
}

impl Brings {
    fn among(headers: &http::HeaderMap) -> Self {
        let mut out = Self::default();
        for name in headers.keys().map(|name| name.as_str()) {
            match name.as_bytes() {
                [b'x', b'-', b'h', b'b', b'-', ..] => out.hb = true,
                [b'x', b'-', b'f', ..] => out.forwarded = true,
                [b'x', b'-', b'o', ..] => out.original = true,
                b"x-request-id" => out.id = true,
                b"proxy" => out.proxy = true,
                _ => {}
            }
        }
        out
    }
}

/// Decide whom the request is from, as the HTTP/1 engine does.
fn find_origin(session: &Session, ctx: &mut Ctx, peer: Option<std::net::IpAddr>, asked_port: Option<u16>, brings: &Brings) {
    let plan = Arc::clone(&ctx.plan);
    let headers = &session.req_header().headers;
    let via = Via { peer: peer.unwrap_or(std::net::IpAddr::from([0, 0, 0, 0])), tls: is_https(session, ctx), port: asked_port };
    let from = plan.real_ip.origin(via, plan.https_port, |name| {
        if !brings.forwarded && crate::runtime::h1::framing::is_forwarded(name) {
            return None;
        }
        let mut values = headers.get_all(name).iter().map(|value| String::from_utf8_lossy(value.as_bytes()));
        let one = values.next()?.into_owned();
        Some(values.fold(one, |all, more| format!("{all}, {more}")))
    });
    ctx.remote = from.ip.to_string();
    ctx.from = Some(from);
    let has_id = brings.id && headers.get("x-request-id").is_some_and(|id| !id.is_empty());
    ctx.request_id = (plan.real_ip.request_ids && !has_id).then(crate::plan::request_id);
}

/// The host the client asked for, perhaps of a proxy.
fn forwarded_host(ctx: &Ctx) -> &str {
    ctx.from.as_ref().and_then(|from| from.host.as_deref()).unwrap_or(&ctx.host)
}

fn client_ip(session: &Session) -> Option<std::net::IpAddr> {
    session.client_addr().and_then(|addr| addr.as_inet().map(|sock| sock.ip().to_canonical()))
}

fn header_value(name: &'static str, value: &str) -> Result<http::HeaderValue> {
    value.try_into().map_err(|e| Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("{name}: {e}")))
}

fn header(req: &mut RequestHeader, name: &'static str, value: &str) -> Result<()> {
    req.insert_header(name, value).map_err(|e| Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("{name}: {e}")))
}

fn connection_is_tls(session: &Session) -> bool {
    session.digest().and_then(|d| d.ssl_digest.as_ref()).is_some()
}

/// The client's connection is HTTPS: TLS to Pingora, or TLS to the fast engine that handed
/// the request over.
fn is_https(session: &Session, ctx: &Ctx) -> bool {
    ctx.handoff_https || connection_is_tls(session)
}

fn wants_redirect(plan: &Plan, ctx: &Ctx) -> bool {
    if ctx.from.as_ref().is_some_and(|from| from.scheme != "http") {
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

fn content_length(req: &RequestHeader) -> Option<usize> {
    req.headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok())
}

async fn respond(session: &mut Session, status: u16, body: &'static str) -> Result<()> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = ResponseHeader::build(code, None)?;
    resp.insert_header("content-type", "text/plain")?;
    resp.insert_header("content-length", body.len())?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from_static(body.as_bytes())), true).await?;
    Ok(())
}

/// The request says its body is over `proxy-body-size`.
fn too_long(session: &Session, ctx: &Ctx) -> bool {
    content_length(session.req_header()).is_some_and(|len| len > ctx.body_limit)
}

/// `location` may hold what the client sent, which need not be ASCII.
async fn redirect(session: &mut Session, ctx: &Ctx, status: u16, location: &str) -> Result<()> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
    let mut resp = ResponseHeader::build(code, None)?;
    let location = http::HeaderValue::from_bytes(location.as_bytes())
        .map_err(|err| Error::explain(pingora::ErrorType::InvalidHTTPHeader, format!("location: {err}")))?;
    resp.insert_header("location", location)?;
    resp.insert_header("content-length", 0)?;
    add_ours(&mut resp, session, ctx)?;
    session.write_response_header(Box::new(resp), true).await?;
    Ok(())
}

fn origin(session: &Session) -> Option<String> {
    session.req_header().headers.get("origin").and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// The headers every response of the route carries: CORS, HSTS over HTTPS, and the cookies of
/// the service at `auth-url`.
fn add_ours(resp: &mut ResponseHeader, session: &Session, ctx: &Ctx) -> Result<()> {
    if let Some(cors) = path_rule(&ctx.plan, ctx).and_then(|rule| rule.cors.as_ref()) {
        apply_cors(resp, cors, origin(session).as_deref())?;
    }
    if let Some(hsts) = ctx.plan.hsts.as_ref().filter(|_| is_https(session, ctx)) {
        resp.insert_header("strict-transport-security", hsts)?;
    }
    if !ctx.auth_cookies.is_empty() {
        // nginx's `add_header`, with and without `always`.
        let plain = matches!(resp.status.as_u16(), 200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308);
        let external = path_rule(&ctx.plan, ctx).and_then(|rule| rule.external.as_ref());
        if plain || external.is_some_and(|external| external.always_set_cookie) {
            for cookie in &ctx.auth_cookies {
                resp.append_header("set-cookie", cookie.clone())?;
            }
        }
    }
    Ok(())
}

/// [`respond`] for a request that matched a route.
async fn refuse(session: &mut Session, ctx: &Ctx, status: u16, body: &'static str) -> Result<()> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = ResponseHeader::build(code, None)?;
    resp.insert_header("content-type", "text/plain")?;
    resp.insert_header("content-length", body.len())?;
    add_ours(&mut resp, session, ctx)?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from_static(body.as_bytes())), true).await?;
    Ok(())
}

fn apply_cors(resp: &mut ResponseHeader, cors: &crate::plan::Cors, origin: Option<&str>) -> Result<()> {
    for (name, value) in cors.headers(origin) {
        if crate::plan::adds_to_upstream(name) {
            resp.append_header(name, value)?;
        } else {
            resp.insert_header(name, value)?;
        }
    }
    Ok(())
}

fn canary_selected(session: &Session, canary: &crate::plan::Canary) -> bool {
    let header = canary.header.as_deref().and_then(|name| session.req_header().headers.get(name)).and_then(|v| v.to_str().ok());
    canary.pick(header, crate::plan::Canary::roll)
}

fn cookie_addr(session: &Session, name: &str) -> Option<SocketAddr> {
    let raw = session.req_header().headers.get("cookie")?.to_str().ok()?;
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
    session.response_written().map(|resp| resp.status.as_u16())
}

/// The same bytes as the HTTP/1 engine hashes, so both send a request to the same endpoint.
fn hash_of(set: &crate::plan::BackendSet, session: &Session, ctx: &Ctx) -> Option<Vec<u8>> {
    let crate::plan::LbPolicy::Hash(key) = &set.policy else {
        return None;
    };
    Some(with_vars(session, ctx, |vars| key.material(vars)))
}

/// Its size on an HTTP/1.1 connection: names, values, `: ` and line ends, and the status line.
fn head_size(response: &ResponseHeader) -> usize {
    let reason = response.get_reason_phrase().map_or(0, str::len);
    "HTTP/1.1 200 \r\n\r\n".len()
        + reason
        + response.headers.iter().map(|(name, value)| name.as_str().len() + value.len() + 4).sum::<usize>()
}

/// An answer whose status `proxy-next-upstream` lists: not a failure, only not taken.
const ELSEWHERE: pingora::ErrorType = pingora::ErrorType::Custom("another endpoint");

fn reason_to_retry(err: &Error, ctx: &Ctx) -> bool {
    let next = path_rule(&ctx.plan, ctx).map(|r| r.next_upstream).unwrap_or_default();
    match err.etype() {
        pingora::ErrorType::InvalidHTTPHeader => next.invalid_header,
        _ if is_timeout(err) => next.timeout,
        _ => next.error,
    }
}

fn is_timeout(err: &Error) -> bool {
    matches!(err.etype(), pingora::ErrorType::ConnectTimedout | pingora::ErrorType::ReadTimedout | pingora::ErrorType::WriteTimedout)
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

/// Carry running state from the plan being replaced: backends with their health and
/// in-flight counts, and rate and connection limits.
pub fn reuse_handles(previous: &Plan, next: &mut Plan) {
    for (id, handle) in &mut next.backends {
        let Some(old) = previous.backends.get(id) else {
            continue;
        };
        let mut set = std::mem::replace(handle, Arc::clone(old)).set.load_full();
        let old_set = old.set.load();
        if same_addrs(&old_set, &set) {
            continue;
        }
        // Just compiled, so nothing else holds it.
        if let Some(set) = Arc::get_mut(&mut set) {
            copy_state(&old_set, set);
        }
        old.set.store(set);
    }
    reuse_limits(previous, next);
}

/// Without this every reconcile would hand each client a fresh allowance.
fn reuse_limits(previous: &Plan, next: &mut Plan) {
    let mut old = std::collections::HashMap::new();
    for host in &previous.hosts {
        for rule in host.paths.iter().filter(|r| r.limits.limits != Limits::default()) {
            old.insert((&host.gateway, &host.name, &rule.namespace, &rule.ingress, &rule.path_label), &rule.limits);
        }
    }
    for host in &mut next.hosts {
        for rule in &mut host.paths {
            let key = (&host.gateway, &host.name, &rule.namespace, &rule.ingress, &rule.path_label);
            if let Some(state) = old.get(&key).filter(|state| state.limits == rule.limits.limits) {
                rule.limits = Arc::clone(state);
            }
        }
    }
}

fn same_addrs(a: &crate::plan::BackendSet, b: &crate::plan::BackendSet) -> bool {
    a.endpoints.len() == b.endpoints.len()
        && a.refused == b.refused
        && a.endpoints.iter().zip(b.endpoints.iter()).all(|(l, r)| l.addr == r.addr && l.weight == r.weight)
        && a.policy == b.policy
        && a.protocol == b.protocol
}

fn copy_state(old: &crate::plan::BackendSet, new: &mut crate::plan::BackendSet) {
    for ep in &mut new.endpoints {
        if let Some(prev) = old.endpoints.iter().find(|p| p.addr == ep.addr) {
            ep.fails.store(prev.fails.load(Ordering::Relaxed), Ordering::Relaxed);
            ep.inflight = Arc::clone(&prev.inflight);
            ep.down_until.store(prev.down_until.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{BackendHandle, BackendSet, LbPolicy, LimitState, Protocol};

    fn plan(limits: Limits, addrs: &[&str]) -> Plan {
        let mut plan = crate::static_plan("a", "/", vec!["127.0.0.1:1".parse().unwrap()], 443);
        plan.hosts[0].paths[0].limits = Arc::new(LimitState::from_limits(limits));
        let addrs = addrs.iter().map(|a| a.parse().unwrap()).collect();
        let set = BackendSet::new("static/upstream", addrs, LbPolicy::LeastConn, Protocol::Http);
        plan.backends.insert("static/upstream".into(), BackendHandle::new(set));
        plan
    }

    #[test]
    fn a_new_plan_does_not_refill_rate_limits() {
        let limits = Limits { rpm: Some(5), burst_multiplier: Some(1), ..Limits::default() };
        let client = "203.0.113.1".parse().unwrap();
        let mut current = plan(limits, &["127.0.0.1:1"]);
        let mut allowed = 0;
        for _ in 0..5 {
            allowed += (0..10).filter(|_| current.hosts[0].paths[0].limits.acquire(client).is_some()).count();
            let mut next = plan(limits, &["127.0.0.1:1"]);
            reuse_handles(&current, &mut next);
            current = next;
        }
        assert_eq!(allowed, 6, "rate plus burst, once");
        let mut raised = plan(Limits { rpm: Some(50), ..limits }, &["127.0.0.1:1"]);
        reuse_handles(&current, &mut raised);
        assert!(raised.hosts[0].paths[0].limits.acquire(client).is_some(), "a changed limit starts over");
    }

    #[test]
    fn requests_in_flight_survive_a_membership_change() {
        let old = plan(Limits::default(), &["127.0.0.1:1", "127.0.0.1:2"]);
        let held = old.backends["static/upstream"].set.load().track(1);
        let mut next = plan(Limits::default(), &["127.0.0.1:2", "127.0.0.1:3"]);
        reuse_handles(&old, &mut next);
        let count = || next.backends["static/upstream"].set.load().endpoints[0].inflight.load(Ordering::Relaxed);
        assert_eq!(count(), 1);
        drop(held);
        assert_eq!(count(), 0);
    }
}
