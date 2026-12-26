//! Routing for the port-80 engine: one parsed request head in, one action out.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::metrics::{self, RouteMetrics};
use crate::plan::{
    self, match_on, ClientCert, HostClientAuth, InFlight, LbPolicy, LimitSlot, NextUpstream, Origin, Plan, Protocol, Refusal, RequestVars,
    Shown, Verdict, Via,
};
use crate::runtime::h1::framing::{is_forwarded, normalize_path, BodyKind, RequestHead};

pub(crate) enum Action {
    Reply {
        status: u16,
        body: &'static str,
        extra: Vec<(&'static str, String)>,
    },
    Proxy(ProxyTarget),
    /// The backend speaks HTTPS or gRPC, or the login needs a bcrypt hash: send `head`, the
    /// client's own request, to the local Pingora listener, which applies the route.
    Handoff {
        head: Vec<u8>,
        timeouts: Timeouts,
        body_limit: u64,
        head_limit: usize,
        metrics: Arc<RouteMetrics>,
        /// Admitted here, so Pingora does not count the request against the limits again.
        limit: Option<LimitSlot>,
    },
}

pub(crate) struct ProxyTarget {
    pub addr: SocketAddr,
    /// Complete upstream request head, body framing headers included.
    pub head: Vec<u8>,
    pub response_headers: Vec<(&'static str, String)>,
    pub limit: Option<LimitSlot>,
    pub inflight: Option<InFlight>,
    pub metrics: Arc<RouteMetrics>,
    pub timeouts: Timeouts,
    pub next_upstream: NextUpstream,
    pub body_limit: u64,
    /// `proxy-buffer-size` for the response head.
    pub head_limit: usize,
    pub backend: String,
    pub close_upstream: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timeouts {
    pub connect: Duration,
    pub read: Duration,
    pub send: Duration,
}

fn refuse(auth: &HostClientAuth, refusal: Refusal) -> Action {
    if let Some(page) = auth.error_page(refusal) {
        return Action::Reply { status: 302, body: "", extra: vec![("location", page.to_string())] };
    }
    let (status, body) = refusal.answer();
    reply(status, body)
}

fn reply(status: u16, body: &'static str) -> Action {
    Action::Reply { status, body, extra: Vec::new() }
}

/// Decide what to do with `req`. A reply is counted here; the engine records the rest once
/// it knows how they ended.
pub(crate) fn dispatch(
    plan: &Plan,
    req: &RequestHead<'_>,
    via: Via,
    cert: Option<&ClientCert>,
    local_ip: Option<IpAddr>,
    can_handoff: bool,
) -> Action {
    let mut route = metrics::unmatched();
    let mut headers = Vec::new();
    let mut action = decide(plan, req, via, cert, local_ip, can_handoff, &mut route, &mut headers);
    if let Action::Reply { status, extra, .. } = &mut action {
        route.count(*status);
        // Refusals carry them too: without CORS headers a script cannot tell a 401 from a
        // network error.
        for (name, value) in headers {
            if !extra.iter().any(|(have, _)| *have == name) {
                extra.push((name, value));
            }
        }
    }
    action
}

#[inline(always)]
fn decide<'a>(
    plan: &'a Plan,
    req: &RequestHead<'_>,
    via: Via,
    cert: Option<&ClientCert>,
    local_ip: Option<IpAddr>,
    can_handoff: bool,
    route: &mut &'a Arc<RouteMetrics>,
    ours: &mut Vec<(&'static str, String)>,
) -> Action {
    let secure = via.tls;
    if let Some(hsts) = plan.hsts.as_ref().filter(|_| secure) {
        ours.push(("strict-transport-security", hsts.clone()));
    }
    if req.method.eq_ignore_ascii_case("TRACE") {
        // It would echo the request, cookies included, back to a script.
        return reply(405, "method not allowed\n");
    }
    let Ok(path) = normalize_path(req.path) else {
        return reply(400, "bad request\n");
    };
    let path: &str = &path;
    let header_refs: Vec<(&str, &str)> =
        req.headers.iter().filter_map(|(name, value)| Some((*name, std::str::from_utf8(value).ok()?))).collect();
    let from = plan.real_ip.origin(via, plan.https_port, |name| {
        // What the parser set aside, which is nothing for most requests, or a header of another name.
        let among = if is_forwarded(name) { &req.forwarded } else { &req.headers };
        let mut values = among.iter().filter(|(have, _)| have.eq_ignore_ascii_case(name));
        let one = String::from_utf8_lossy(values.next()?.1).into_owned();
        Some(values.fold(one, |all, (_, more)| format!("{all}, {}", String::from_utf8_lossy(more))))
    });
    let client_ip = from.ip;
    if !plan.blocked.is_empty() && plan.blocked.stops(client_ip, |name| header_value(&header_refs, name)) {
        return reply(403, "forbidden\n");
    }
    let gateway = local_ip.and_then(|ip| plan.gateway_for(ip));
    if let Some(location) = plan.other_www(req.host, &from, req.target) {
        return Action::Reply { status: plan.redirect_code, body: "", extra: vec![("location", location)] };
    }
    let Some(mut found) = match_on(plan, gateway, req.host, path, &header_refs) else {
        return reply(404, "not found\n");
    };
    let host_tls = plan.hosts.get(found.host_idx).is_some_and(|h| h.tls);
    let rule = found.path_idx.and_then(|idx| plan.hosts.get(found.host_idx)?.paths.get(idx));
    if let Some(rule) = rule {
        *route = &rule.metrics;
    }
    let vars = |client| RequestVars {
        target: req.target,
        path,
        query: req.query,
        host: req.host,
        client,
        secure,
        pass_scheme: &from.scheme,
        best_host: from.host.as_deref().unwrap_or(req.host),
        method: req.method,
        headers: &header_refs,
        captures: &found.captures,
    };
    let body_limit = rule.and_then(|r| r.body_limit).unwrap_or(plan.body_limit) as u64;
    let timeouts = Timeouts {
        connect: rule.and_then(|r| r.connect_timeout).unwrap_or(plan.connect_timeout),
        read: rule.and_then(|r| r.read_timeout).unwrap_or(plan.read_timeout),
        send: rule.and_then(|r| r.send_timeout).unwrap_or(plan.send_timeout),
    };
    let head_limit = rule.and_then(|r| r.proxy_buffer_size).unwrap_or(plan.proxy_buffer_size);
    let origin = header_value(&header_refs, "origin");
    if let Some(cors) = rule.and_then(|r| r.cors.as_ref()) {
        ours.extend(cors.headers(origin));
    }
    // The order is nginx's. Redirects and CORS preflights come first (rewrite phase), so
    // nobody is asked for a password over cleartext; then rate limits (preaccess), so they
    // slow down password guessing; then allow lists and passwords (access).
    let client_auth = plan.hosts.get(found.host_idx).and_then(|host| host.client_auth.as_ref());
    let mut shown = None;
    if let Some(auth) = client_auth.filter(|_| secure) {
        let ours = cert.is_some_and(|cert| plan.find_host(&cert.sni) == Some(found.host_idx));
        shown = match auth.judge(cert, ours) {
            Ok(shown) => Some(shown),
            Err(refusal) => return refuse(auth, refusal),
        };
    }
    if let Some(rule) = rule {
        if rule.denied {
            return reply(503, "service unavailable\n");
        }
        if let Some(root) = rule.app_root.as_deref() {
            if path == "/" {
                // nginx's `rewrite ... redirect` answers with an absolute URL.
                let scheme = if secure { "https" } else { "http" };
                return Action::Reply { status: 302, body: "", extra: vec![("location", format!("{scheme}://{}{root}", req.host))] };
            }
        }
        let allowed = rule.cors.as_ref().is_some_and(|cors| cors.allowed(origin).is_some());
        if allowed && req.method.eq_ignore_ascii_case("OPTIONS") {
            return reply(204, "");
        }
        if let Some(elsewhere) = &rule.elsewhere {
            let location = elsewhere.location(&vars(&client_ip.to_string()));
            return Action::Reply { status: elsewhere.status, body: "", extra: vec![("location", location)] };
        }
    }
    // A client that already came over HTTPS, here or to a proxy, is never redirected to it.
    let redirect = from.scheme == "http"
        && rule
            .and_then(|r| r.force_ssl_redirect.then_some(true))
            .or_else(|| rule.and_then(|r| r.ssl_redirect).map(|flag| flag && host_tls))
            .unwrap_or(plan.ssl_redirect && host_tls);
    if redirect {
        let loc = plan::https_location(plan, from.host.as_deref().unwrap_or(req.host), req.target);
        return Action::Reply { status: plan.redirect_code, body: "", extra: vec![("location", loc)] };
    }
    if let Some(auth) = client_auth.filter(|_| !secure) {
        shown = match auth.judge_cleartext(rule.is_some_and(|rule| rule.open)) {
            Ok(shown) => Some(shown),
            Err(refusal) => return refuse(auth, refusal),
        };
    }
    let shown = shown.as_deref();
    let mut limit = None;
    if let Some(rule) = rule {
        limit = rule.limits.acquire(client_ip);
        if limit.is_none() {
            return reply(429, "too many requests\n");
        }
        let address = plan::address(&rule.denylist, &rule.whitelist, client_ip);
        let external = rule.external.is_some();
        // Whoever has a password to give is not turned away for the address alone.
        let hopeless = !rule.satisfy_any || (rule.auth.is_none() && !external);
        if address == Some(false) && hopeless {
            return reply(403, "forbidden\n");
        }
        if let BodyKind::Length(len) = req.body {
            if len > body_limit {
                return reply(413, "payload too large\n");
            }
        }
        let settled = rule.satisfy_any && address == Some(true);
        if external {
            if !can_handoff {
                return reply(503, "service unavailable\n");
            }
            // Pingora asks the service, if it comes to that. It looks at the password too, for a
            // `401` may lead to the service's sign-in page.
            let head = handoff_head(req, via, None, shown);
            return Action::Handoff { head, timeouts, body_limit, head_limit, metrics: Arc::clone(route), limit };
        }
        if let Some(auth) = rule.auth.as_ref().filter(|_| !settled) {
            let header = header_value(&header_refs, "authorization");
            let allowed = match auth.check_quick(header) {
                Some(allowed) => allowed,
                // A bcrypt hash would hold up every connection of this worker.
                None if can_handoff => {
                    let head = handoff_head(req, via, None, shown);
                    return Action::Handoff { head, timeouts, body_limit, head_limit, metrics: Arc::clone(route), limit };
                }
                None => auth.check(header),
            };
            if plan::weigh(rule.satisfy_any, address, Some(allowed), false) != Verdict::In {
                return Action::Reply {
                    status: 401,
                    body: "unauthorized\n",
                    extra: vec![("WWW-Authenticate", format!("Basic realm=\"{}\"", auth.realm))],
                };
            }
        }
    }
    if let Some(redir) = rule.and_then(|item| item.redirect.as_ref()) {
        let prefix = rule
            .and_then(|item| match &item.kind {
                plan::PathKind::Prefix(prefix) => Some(prefix.as_str()),
                _ => None,
            })
            .unwrap_or("");
        let (status, loc) = plan::redirect_location(redir, req.host, req.path, req.query, prefix);
        return Action::Reply { status, body: "", extra: vec![("location", loc)] };
    }
    let mut backend_id = found.backend_id.as_str();
    let mut use_canary = None;
    if let Some(rule) = rule {
        if let Some(canary) = &rule.canary {
            let hit = canary_hit(&header_refs, canary);
            use_canary = Some(hit);
            if hit {
                backend_id = canary.backend.as_str();
                *route = &canary.metrics;
            }
        }
    }
    if backend_id.is_empty() {
        return reply(500, "no backend\n");
    }
    let Some(handle) = plan.backends.get(backend_id) else {
        return reply(500, "no backend\n");
    };
    let set = handle.set.load();
    // The backends behind these protocols are Ingress ones, which have no refused share.
    if set.protocol != Protocol::Http {
        let head = handoff_head(req, via, use_canary, shown);
        return Action::Handoff { head, timeouts, body_limit, head_limit, metrics: Arc::clone(route), limit };
    }
    if set.refuses() {
        return reply(500, "no backend\n");
    }
    if let Some(location) = rule.and_then(|r| plan::rewrite_redirect(r.rewrite.as_deref()?, &found.captures, req.query)) {
        return Action::Reply { status: 302, body: "", extra: vec![("location", location)] };
    }
    let target = match rule.and_then(|r| r.rewrite.as_deref()) {
        Some(rewrite) => std::borrow::Cow::Owned(plan::apply_rewrite(rewrite, &found.captures, req.query)),
        None => std::borrow::Cow::Borrowed(req.target),
    };
    let client = client_ip.to_string();
    let sticky = rule.and_then(|r| r.affinity.as_ref()).and_then(|affinity| cookie_addr(&header_refs, &affinity.cookie));
    let hash = match &set.policy {
        LbPolicy::Hash(key) => Some(key.material(&vars(&client))),
        _ => None,
    };
    let Some(index) = set.select(hash.as_deref(), &[], sticky) else {
        return reply(503, "no backend\n");
    };
    let addr = set.endpoints[index].addr;
    if let Some(affinity) = rule.and_then(|r| r.affinity.as_ref()) {
        // Also when the endpoint in the cookie is gone: the client settles on this one.
        if sticky != Some(addr) {
            ours.push(("set-cookie", affinity.set_cookie(&addr.to_string(), secure)));
        }
    }
    let backend = if use_canary == Some(true) { backend_id.to_string() } else { std::mem::take(&mut found.backend_id) };
    Action::Proxy(ProxyTarget {
        addr,
        head: build_head(req, &target, rule, &client, plan, &from, shown),
        response_headers: std::mem::take(ours),
        limit,
        inflight: set.track(index),
        metrics: Arc::clone(route),
        timeouts,
        next_upstream: rule.map(|r| r.next_upstream).unwrap_or_default(),
        body_limit,
        head_limit,
        backend,
        close_upstream: false,
    })
}

/// Upstream request head with the headers ingress-nginx sets. No `Connection` header:
/// HTTP/1.1 is persistent by default, as with ingress-nginx's keepalive upstreams.
fn build_head(
    req: &RequestHead<'_>,
    target: &str,
    rule: Option<&plan::PathRule>,
    client: &str,
    plan: &Plan,
    from: &Origin,
    shown: Option<&Shown>,
) -> Vec<u8> {
    let host = from.host.as_deref().unwrap_or(req.host);
    let id;
    let mut extra: Vec<(&str, &str)> = Vec::with_capacity(12);
    if plan.real_ip.request_ids && !req.headers.iter().any(|(name, value)| is_request_id(name) && !value.is_empty()) {
        id = plan::request_id();
        extra.push(("X-Request-ID", id.as_str()));
    }
    extra.extend([
        ("X-Real-IP", client),
        ("X-Forwarded-For", from.forwarded_for.as_deref().unwrap_or(client)),
        ("X-Forwarded-Host", host),
        ("X-Forwarded-Port", &from.port),
        ("X-Forwarded-Proto", &from.scheme),
        // ingress-nginx's own names for it, which applications behind it trust.
        ("X-Forwarded-Scheme", &from.scheme),
        ("X-Scheme", &from.scheme),
    ]);
    extra.extend(from.original_for.as_deref().map(|value| ("X-Original-Forwarded-For", value)));
    extra.extend(from.original_host.as_deref().map(|value| ("X-Original-Forwarded-Host", value)));
    if let Some(shown) = shown {
        extra.extend(shown.values().map(|(at, value)| (plan::CERT_HEADERS[at], value)));
    }
    write_head(req, target, rule, host, extra, plan.underscores_in_headers, shown.is_some())
}

fn is_request_id(name: &str) -> bool {
    name.len() == 12 && name.eq_ignore_ascii_case("x-request-id")
}

/// The client's own request for Pingora, which matches the route again and applies all of
/// it: sending a rewritten path or a stripped password would apply the route twice.
/// So with who it is from: Pingora gets what is known about the connection, in headers that
/// only the handoff socket may carry, and what the client or its proxy said.
fn handoff_head(req: &RequestHead<'_>, via: Via, canary: Option<bool>, shown: Option<&Shown>) -> Vec<u8> {
    let (peer, port) = (via.peer.to_string(), via.port.map(|port| port.to_string()));
    let mut extra = vec![("X-Hb-Client-Addr", peer.as_str()), ("X-Hb-Admitted", "1")];
    if via.tls {
        extra.push(("X-Hb-Forwarded-Proto", "https"));
    }
    extra.extend(port.as_deref().map(|port| ("X-Hb-Port", port)));
    if let Some(hit) = canary {
        extra.push(("X-Hb-Canary", if hit { "1" } else { "0" }));
    }
    extra.extend(req.forwarded.iter().filter_map(|(name, value)| Some((*name, std::str::from_utf8(value).ok()?))));
    if let Some(shown) = shown {
        extra.extend(shown.values().map(|(at, value)| (HANDED_OVER[at], value)));
    }
    // Pingora drops the header names that should not pass.
    write_head(req, req.target, None, req.host, extra, true, false)
}

/// [`plan::CERT_HEADERS`] on their way to Pingora.
pub(crate) const HANDED_OVER: [&str; 4] = ["X-Hb-Cert-Verify", "X-Hb-Cert-Subject", "X-Hb-Cert-Issuer", "X-Hb-Cert-Pem"];

/// `cert_said`: what the client itself says of its certificate is dropped.
fn write_head<'a>(
    req: &'a RequestHead<'_>,
    target: &str,
    rule: Option<&plan::PathRule>,
    host: &str,
    extra: Vec<(&'a str, &'a str)>,
    underscores: bool,
    cert_said: bool,
) -> Vec<u8> {
    use crate::runtime::h1::framing::write_request_head;
    let length;
    let mut extra: Vec<(&str, &str)> = extra;
    match req.body {
        BodyKind::Length(n) => {
            length = n.to_string();
            extra.push(("Content-Length", &length));
        }
        BodyKind::Chunked => extra.push(("Transfer-Encoding", "chunked")),
        _ if req.declared_length == Some(0) => extra.push(("Content-Length", "0")),
        _ => {}
    }
    if req.upgrade {
        extra.push(("Connection", "upgrade"));
    }
    let mut head = Vec::with_capacity(512 + req.head_len);
    let host = [("Host", host.as_bytes())];
    // ingress-nginx does not pass basic-auth credentials to the upstream.
    let strip_auth = rule.is_some_and(|r| r.auth.is_some());
    let keep = |name: &str| {
        // An empty X-Request-ID is none, and has been replaced.
        !name.eq_ignore_ascii_case("host")
            && !(strip_auth && name.eq_ignore_ascii_case("authorization"))
            && !(cert_said && plan::CERT_HEADERS.iter().any(|said| name.eq_ignore_ascii_case(said)))
            && plan::forwards_header(name, underscores)
    };
    let mods = rule.map(|r| &r.request_headers).filter(|m| !(m.set.is_empty() && m.add.is_empty() && m.remove.is_empty()));
    match mods {
        None => {
            let headers =
                host.iter().copied().chain(req.headers.iter().copied().filter(|(n, v)| keep(n) && (!v.is_empty() || !is_request_id(n))));
            write_request_head(&mut head, req.method, target, headers, &extra);
        }
        Some(mods) => {
            let mut owned: Vec<(String, String)> = req
                .headers
                .iter()
                .filter(|(n, v)| keep(n) && (!v.is_empty() || !is_request_id(n)))
                .map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v).into_owned()))
                .collect();
            mods.apply(&mut owned);
            // The forwarded headers are written after these; the route's own come first.
            extra.retain(|(name, _)| {
                let is = |other: &String| other.eq_ignore_ascii_case(name);
                !name.starts_with("X-") || !(mods.remove.iter().any(is) || mods.set.iter().any(|(set, _)| is(set)))
            });
            let headers = host.iter().copied().chain(owned.iter().map(|(n, v)| (n.as_str(), v.as_bytes())));
            write_request_head(&mut head, req.method, target, headers, &extra);
        }
    }
    head
}

fn header_value<'a>(headers: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| *value)
}

fn canary_hit(headers: &[(&str, &str)], canary: &plan::Canary) -> bool {
    let header = canary.header.as_deref().and_then(|name| header_value(headers, name));
    canary.pick(header, plan::Canary::roll)
}

fn cookie_addr(headers: &[(&str, &str)], name: &str) -> Option<SocketAddr> {
    let raw = header_value(headers, "cookie")?;
    raw.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key == name).then(|| value.trim().parse().ok()).flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::{apply_basic_auth, compile, ClusterView, WatchConfig};
    use crate::plan::{BasicAuth, Plan};
    use crate::runtime::h1::framing::parse_request;
    use k8s_openapi::api::core::v1::Service;
    use k8s_openapi::api::discovery::v1::EndpointSlice;
    use k8s_openapi::api::networking::v1::Ingress;

    const CLIENT: &str = "10.1.0.9";

    fn ingress(value: serde_json::Value) -> Ingress {
        serde_json::from_value(value).unwrap()
    }

    fn simple(annotations: serde_json::Value) -> Ingress {
        ingress(serde_json::json!({
            "metadata": {"name": "app", "namespace": "shop", "annotations": annotations},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [{
                "path": "/", "pathType": "Prefix",
                "backend": {"service": {"name": "web", "port": {"number": 80}}}
            }]}}]}
        }))
    }

    fn plan_for(ingresses: &[Ingress]) -> Plan {
        let svc = |name: &str| -> Service {
            serde_json::from_value(serde_json::json!({
                "metadata": {"name": name, "namespace": "shop"},
                "spec": {"ports": [{"name": "http", "port": 80, "targetPort": 8080}]}
            }))
            .unwrap()
        };
        let slices: Vec<EndpointSlice> = serde_json::from_value(serde_json::json!([
            {
                "metadata": {"name": "web", "namespace": "shop", "labels": {"kubernetes.io/service-name": "web"}},
                "addressType": "IPv4",
                "endpoints": [{"addresses": ["10.0.0.1"], "conditions": {"ready": true}}],
                "ports": [{"name": "http", "port": 8080}]
            },
            {
                "metadata": {"name": "canary", "namespace": "shop", "labels": {"kubernetes.io/service-name": "canary"}},
                "addressType": "IPv4",
                "endpoints": [{"addresses": ["10.0.0.2"], "conditions": {"ready": true}}],
                "ports": [{"name": "http", "port": 8080}]
            }
        ]))
        .unwrap();
        compile(
            &WatchConfig::default(),
            &ClusterView {
                ingresses,
                services: &[svc("web"), svc("canary")],
                slices: &slices,
                secrets: &[],
                config: None,
                default_secret: None,
                gateway_classes: &[],
                gateways: &[],
                http_routes: &[],
                grants: &[],
                namespaces: &[],
            },
        )
        .plan
    }

    fn run(plan: &Plan, raw: &str) -> Action {
        run_on(plan, raw, false)
    }

    fn run_on(plan: &Plan, raw: &str, secure: bool) -> Action {
        let head = parse_request(raw.as_bytes()).unwrap().unwrap();
        dispatch(plan, &head, Via { peer: CLIENT.parse().unwrap(), tls: secure, port: None }, None, None, true)
    }

    #[test]
    fn proxy_body_size_zero_means_no_limit() {
        // ingress-nginx: "0" disables the client_max_body_size check.
        let plan = plan_for(&[simple(serde_json::json!({"nginx.ingress.kubernetes.io/proxy-body-size": "0"}))]);
        let action = run(&plan, "POST / HTTP/1.1\r\nHost: app.example\r\nContent-Length: 50000000\r\n\r\n");
        assert!(!matches!(action, Action::Reply { status: 413, .. }), "a 50 MB body is accepted");
        let target = proxied(run(&plan, "POST / HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\n\r\n"));
        assert_eq!(target.body_limit, u64::MAX);
    }

    #[test]
    fn rate_limits_count_each_client_separately() {
        let plan = plan_for(&[simple(serde_json::json!({
            "nginx.ingress.kubernetes.io/limit-rpm": "1",
            "nginx.ingress.kubernetes.io/limit-burst-multiplier": "1"
        }))]);
        let head = parse_request(b"GET / HTTP/1.1\r\nHost: app.example\r\n\r\n").unwrap().unwrap();
        let from = |ip: &str| dispatch(&plan, &head, Via { peer: ip.parse().unwrap(), tls: false, port: None }, None, None, true);
        let limited = |a: &Action| matches!(a, Action::Reply { status: 429, .. });
        assert!(!limited(&from("198.51.100.1")));
        assert!(!limited(&from("198.51.100.1")), "burst 1");
        assert!(limited(&from("198.51.100.1")));
        assert!(!limited(&from("198.51.100.2")), "another client keeps its own allowance");
    }

    #[test]
    fn a_handoff_from_tls_tells_pingora_the_client_used_https() {
        let plan = plan_for(&[simple(serde_json::json!({"nginx.ingress.kubernetes.io/backend-protocol": "HTTPS"}))]);
        for (secure, want) in [(true, true), (false, false)] {
            let Action::Handoff { head, .. } = run_on(&plan, "GET / HTTP/1.1\r\nHost: app.example\r\n\r\n", secure) else {
                panic!("HTTPS backends are handed off");
            };
            let head = String::from_utf8(head).unwrap();
            assert_eq!(head.contains("X-Hb-Forwarded-Proto: https\r\n"), want, "secure={secure}: {head}");
        }
    }

    fn proxied(action: Action) -> ProxyTarget {
        match action {
            Action::Proxy(target) => target,
            Action::Reply { status, .. } => panic!("expected proxy, got reply {status}"),
            Action::Handoff { .. } => panic!("expected proxy, got handoff"),
        }
    }

    fn head_text(target: &ProxyTarget) -> String {
        String::from_utf8(target.head.clone()).unwrap()
    }

    #[test]
    fn http1_path_applies_rewrite_auth_and_canary() {
        let primary = ingress(serde_json::json!({
            "metadata": {"name": "app", "namespace": "shop", "annotations": {
                "nginx.ingress.kubernetes.io/use-regex": "true",
                "nginx.ingress.kubernetes.io/rewrite-target": "/$2",
                "nginx.ingress.kubernetes.io/auth-type": "basic"
            }},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [{
                "path": "/api(/|$)(.*)", "pathType": "ImplementationSpecific",
                "backend": {"service": {"name": "web", "port": {"number": 80}}}
            }]}}]}
        }));
        let canary = ingress(serde_json::json!({
            "metadata": {"name": "app-canary", "namespace": "shop", "annotations": {
                "nginx.ingress.kubernetes.io/canary": "true",
                "nginx.ingress.kubernetes.io/canary-by-header": "X-Canary"
            }},
            "spec": {"ingressClassName": "nginx", "rules": [{"host": "app.example", "http": {"paths": [{
                "path": "/api(/|$)(.*)", "pathType": "ImplementationSpecific",
                "backend": {"service": {"name": "canary", "port": {"number": 80}}}
            }]}}]}
        }));
        let mut plan = plan_for(&[primary.clone(), canary]);
        apply_basic_auth(&mut plan, &primary, BasicAuth::from_htpasswd("user:secret"));

        let denied = run(&plan, "GET /api/v1 HTTP/1.1\r\nHost: app.example\r\n\r\n");
        assert!(matches!(denied, Action::Reply { status: 401, .. }));

        let auth = "Authorization: Basic dXNlcjpzZWNyZXQ=\r\n";
        let allowed = proxied(run(&plan, &format!("GET /api/v1?x=1 HTTP/1.1\r\nHost: app.example\r\n{auth}\r\n")));
        assert!(head_text(&allowed).starts_with("GET /v1?x=1 HTTP/1.1\r\n"), "{}", head_text(&allowed));
        assert_eq!(allowed.addr, "10.0.0.1:8080".parse().unwrap());

        let shifted = proxied(run(&plan, &format!("GET /api/v1 HTTP/1.1\r\nHost: app.example\r\n{auth}X-Canary: always\r\n\r\n")));
        assert_eq!(shifted.addr, "10.0.0.2:8080".parse().unwrap());
    }

    #[test]
    fn upstream_head_is_rebuilt_like_ingress_nginx() {
        let plan = plan_for(&[simple(serde_json::json!({}))]);
        let target = proxied(run(
            &plan,
            "GET /p HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-For: 6.6.6.6\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n",
        ));
        let head = head_text(&target);
        assert!(head.starts_with("GET /p HTTP/1.1\r\nHost: app.example\r\n"), "{head}");
        assert!(head.contains("X-Real-IP: 10.1.0.9\r\n"), "{head}");
        assert!(head.contains("X-Forwarded-For: 10.1.0.9\r\n"), "{head}");
        assert!(head.contains("X-Forwarded-Proto: http\r\n"), "{head}");
        assert!(head.contains("Accept: */*\r\n"), "{head}");
        assert_eq!(head.matches("6.6.6.6").count(), 1, "{head}");
        assert!(head.contains("\r\nX-Original-Forwarded-For: 6.6.6.6\r\n"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("connection:"), "{head}");
        assert_eq!(head.matches("\r\nHost:").count(), 1, "{head}");
        assert!(head.ends_with("\r\n\r\n"));
    }

    #[test]
    fn body_framing_headers_are_written_by_dispatch() {
        let plan = plan_for(&[simple(serde_json::json!({}))]);
        let length = head_text(&proxied(run(&plan, "POST / HTTP/1.1\r\nHost: app.example\r\nContent-Length: 5\r\n\r\n")));
        assert!(length.contains("Content-Length: 5\r\n"), "{length}");
        let empty = head_text(&proxied(run(&plan, "POST / HTTP/1.1\r\nHost: app.example\r\nContent-Length: 0\r\n\r\n")));
        assert!(empty.contains("Content-Length: 0\r\n"), "nginx forwards a declared zero length: {empty}");
        let none = head_text(&proxied(run(&plan, "GET / HTTP/1.1\r\nHost: app.example\r\n\r\n")));
        assert!(!none.contains("Content-Length"), "{none}");
        let chunked = head_text(&proxied(run(&plan, "POST / HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\n\r\n")));
        assert!(chunked.contains("Transfer-Encoding: chunked\r\n"), "{chunked}");
        assert!(!chunked.contains("Content-Length"), "{chunked}");
    }

    #[test]
    fn declared_body_over_limit_is_413() {
        let plan = plan_for(&[simple(serde_json::json!({"nginx.ingress.kubernetes.io/proxy-body-size": "4"}))]);
        let action = run(&plan, "POST / HTTP/1.1\r\nHost: app.example\r\nContent-Length: 5\r\n\r\n");
        assert!(matches!(action, Action::Reply { status: 413, .. }));
        let target = proxied(run(&plan, "POST / HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\n\r\n"));
        assert_eq!(target.body_limit, 4);
    }

    #[test]
    fn path_above_root_is_400() {
        let plan = plan_for(&[simple(serde_json::json!({}))]);
        assert!(matches!(run(&plan, "GET /a/../.. HTTP/1.1\r\nHost: app.example\r\n\r\n"), Action::Reply { status: 400, .. }));
    }

    #[test]
    fn https_grpc_and_grpcs_backends_are_handed_off() {
        for protocol in ["HTTPS", "GRPC", "GRPCS"] {
            let plan = plan_for(&[simple(serde_json::json!({"nginx.ingress.kubernetes.io/backend-protocol": protocol}))]);
            match run(&plan, "GET / HTTP/1.1\r\nHost: app.example\r\nX-Hb-Client-Addr: 6.6.6.6\r\n\r\n") {
                Action::Handoff { head, .. } => {
                    let head = String::from_utf8(head).unwrap();
                    assert!(head.contains("X-Hb-Client-Addr: 10.1.0.9\r\n"), "{protocol}: {head}");
                    assert!(!head.contains("6.6.6.6"), "{protocol}: {head}");
                    // Pingora sets the forwarded headers from X-Hb-Client-Addr; sending ours would double them.
                    assert!(!head.contains("X-Forwarded-For"), "{protocol}: {head}");
                    assert!(!head.contains("X-Real-IP"), "{protocol}: {head}");
                }
                _ => panic!("{protocol} should hand off"),
            }
        }
    }

    #[test]
    fn next_upstream_and_timeouts_come_from_the_rule() {
        let plan = plan_for(&[simple(serde_json::json!({
            "nginx.ingress.kubernetes.io/proxy-read-timeout": "7",
            "nginx.ingress.kubernetes.io/proxy-next-upstream": "off"
        }))]);
        let target = proxied(run(&plan, "GET / HTTP/1.1\r\nHost: app.example\r\n\r\n"));
        assert_eq!(target.timeouts.read, std::time::Duration::from_secs(7));
        assert_eq!(target.timeouts.connect, plan.connect_timeout);
        assert!(!target.next_upstream.error);
    }
}
