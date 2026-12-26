//! Compiled routing plan shared by the proxy and the controller.
//!
//! Host and path tables are built when a plan is published. A request only looks them up.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use once_cell::sync::OnceCell;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::x509::X509;
use regex::Regex;

pub use crate::access::{address, weigh, Blocked, ExternalAuth, ExternalAuthText, Pattern, Verdict};
pub use crate::client_cert::HEADERS as CERT_HEADERS;
pub use crate::client_cert::{ClientAuth, ClientCert, Mode, Refusal, Shown};
pub use crate::origin::{request_id, Origin, RealIp, RequestId, Via};
pub use crate::template::{RequestVars, Template};

/// Process-wide clock origin so health windows stay comparable across threads.
pub fn mono_ms() -> u64 {
    static START: OnceCell<Instant> = OnceCell::new();
    START.get_or_init(Instant::now).elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

#[derive(Clone)]
pub struct CertifiedKey {
    pub leaf: X509,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
}

impl CertifiedKey {
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let mut chain = X509::stack_from_pem(cert_pem).map_err(|e| e.to_string())?;
        if chain.is_empty() {
            return Err("tls certificate PEM is empty".into());
        }
        let leaf = chain.remove(0);
        let key = PKey::private_key_from_pem(key_pem).map_err(|e| e.to_string())?;
        Ok(Self { leaf, chain, key })
    }

    /// Whether the key is the certificate's.
    pub fn belongs_together(&self) -> bool {
        self.leaf.public_key().is_ok_and(|public| public.public_eq(&self.key))
    }

    /// Whether the certificate is valid for `host`: by its DNS names, or its common name
    /// when it has none. `*.example.com` covers one label.
    pub fn covers(&self, host: &str) -> bool {
        let matches = |name: &str| {
            let name = name.to_ascii_lowercase();
            name == host || name.strip_prefix("*.").is_some_and(|suffix| host_matches_wildcard(host, suffix, false))
        };
        let names: Vec<String> = self.leaf.subject_alt_names().iter().flatten().filter_map(|n| n.dnsname().map(str::to_string)).collect();
        if !names.is_empty() {
            return names.iter().any(|name| matches(name));
        }
        let common = self.leaf.subject_name().entries_by_nid(openssl::nid::Nid::COMMONNAME);
        common.filter_map(|entry| entry.data().to_string().ok()).any(|name| matches(&name))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http,
    Https,
    Grpc,
    Grpcs,
}

impl Protocol {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "HTTP" | "HTTP1" => Some(Self::Http),
            "HTTPS" => Some(Self::Https),
            "GRPC" => Some(Self::Grpc),
            "GRPCS" => Some(Self::Grpcs),
            _ => None,
        }
    }

    pub fn tls(self) -> bool {
        matches!(self, Self::Https | Self::Grpcs)
    }

    pub fn h2(self) -> bool {
        matches!(self, Self::Grpc | Self::Grpcs)
    }
}

/// Request header changes from a Gateway `RequestHeaderModifier` filter.
#[derive(Debug, Clone, Default)]
pub struct HeaderMod {
    pub set: Vec<(String, String)>,
    pub add: Vec<(String, String)>,
    pub remove: Vec<String>,
}

impl HeaderMod {
    pub fn apply(&self, headers: &mut Vec<(String, String)>) {
        if !self.remove.is_empty() {
            headers.retain(|(name, _)| !self.remove.iter().any(|gone| gone.eq_ignore_ascii_case(name)));
        }
        for (name, value) in &self.set {
            if let Some(slot) = headers.iter_mut().find(|(have, _)| have.eq_ignore_ascii_case(name)) {
                *slot = (name.clone(), value.clone());
            } else {
                headers.push((name.clone(), value.clone()));
            }
        }
        for (name, value) in &self.add {
            headers.push((name.clone(), value.clone()));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectPath {
    /// `ReplaceFullPath`.
    Full(String),
    /// `ReplacePrefixMatch`. The matched prefix is supplied by the caller.
    Prefix(String),
}

#[derive(Debug, Clone)]
pub struct RequestRedirect {
    pub scheme: Option<String>,
    pub hostname: Option<String>,
    pub path: Option<RedirectPath>,
    pub port: Option<u16>,
    pub status: u16,
}

/// `path` is the request's path as the client sent it, still percent-encoded.
pub fn redirect_location(redir: &RequestRedirect, host: &str, path: &str, query: &str, matched_prefix: &str) -> (u16, String) {
    let scheme = redir.scheme.as_deref().unwrap_or("http");
    let name = redir.hostname.as_deref().unwrap_or_else(|| host_name(host));
    let new_path = match &redir.path {
        Some(RedirectPath::Full(full)) => ensure_slash(full),
        Some(RedirectPath::Prefix(repl)) => {
            let normal = crate::runtime::h1::framing::normalize_path(path).unwrap_or(std::borrow::Cow::Borrowed("/"));
            replace_prefix(&normal, matched_prefix, repl)
        }
        None => path.to_string(),
    };
    let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
    let port = redir.port.unwrap_or(default_port);
    let authority = if port == default_port { name.to_string() } else { format!("{name}:{port}") };
    let loc =
        if query.is_empty() { format!("{scheme}://{authority}{new_path}") } else { format!("{scheme}://{authority}{new_path}?{query}") };
    (redir.status, loc)
}

/// The name in a `Host` header, without its port: `a.example`, `10.0.0.1` or `[::1]`.
pub fn host_name(host: &str) -> &str {
    match host.find(']') {
        Some(end) if host.starts_with('[') => &host[..=end],
        _ => host.split(':').next().unwrap_or(host),
    }
}

/// `host` without port and in lower case. `a.example.` names the same host as `a.example`.
#[inline]
fn bare_host(host: &str) -> String {
    let name = host_name(host);
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// A route that only leads somewhere else.
#[derive(Debug, Clone)]
pub struct Elsewhere {
    pub status: u16,
    pub to: Template,
    /// `to` is a path, and clients get the whole address.
    complete: bool,
}

impl Elsewhere {
    /// `relative`: a path is passed on as it is (`relative-redirects`). The error says why `to`
    /// is not supported.
    pub fn new(status: u16, to: &str, relative: bool) -> Result<Self, String> {
        let rest = to.split_once("://").map_or("", |(_, rest)| rest);
        let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
        if ["$request_uri", "${request_uri}", "$uri", "${uri}"].iter().any(|path| authority.starts_with(path)) {
            return Err("it names no host".into());
        }
        for variable in authority.split('$').skip(1).map(|v| v.trim_start_matches('{')) {
            // Any page could send its visitors through here to wherever it likes.
            if !["host", "http_host", "best_http_host", "request_uri", "uri"].iter().any(|known| variable.starts_with(known)) {
                return Err("the client would choose the host".into());
            }
        }
        let complete = to.starts_with('/') && !relative;
        Ok(Self { status, to: Template::parse(to).map_err(|what| format!("{what} is not supported"))?, complete })
    }

    #[cold]
    pub fn location(&self, vars: &RequestVars<'_>) -> String {
        // These are decoded, and could end the header.
        let captures: Vec<String> = vars.captures.iter().map(|capture| encode_uri(capture)).collect();
        let to = self.to.text(&RequestVars { path: &encode_uri(vars.path), captures: &captures, ..*vars });
        if !self.complete {
            return to;
        }
        format!("{}://{}{to}", if vars.secure { "https" } else { "http" }, host_name(vars.host))
    }
}

/// Where an HTTP request for `target` (path and query as sent) goes on HTTPS.
pub fn https_location(plan: &Plan, host: &str, target: &str) -> String {
    let name = host_name(host);
    let port = if plan.https_port == 443 { String::new() } else { format!(":{}", plan.https_port) };
    format!("https://{name}{port}{target}")
}

fn ensure_slash(path: &str) -> String {
    if path.is_empty() {
        "/".into()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn replace_prefix(path: &str, prefix: &str, repl: &str) -> String {
    let prefix = if prefix.is_empty() || prefix == "/" { "" } else { prefix.trim_end_matches('/') };
    // `path` is decoded: encode what is copied from it, or a client could end the header line.
    let rest = encode_uri(if prefix.is_empty() { path } else { path.strip_prefix(prefix).unwrap_or(path) });
    let rest = rest.as_str();
    let repl = ensure_slash(repl);
    if rest.is_empty() || rest == "/" {
        if repl != "/" && repl.ends_with('/') {
            repl.trim_end_matches('/').to_string()
        } else {
            repl
        }
    } else if repl == "/" {
        if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        }
    } else {
        let rest = if rest.starts_with('/') { rest.to_string() } else { format!("/{rest}") };
        format!("{}{rest}", repl.trim_end_matches('/'))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LbPolicy {
    RoundRobin,
    LeastConn,
    Hash(Template),
}

#[derive(Debug, Clone, Copy)]
pub struct NextUpstream {
    pub error: bool,
    pub timeout: bool,
    pub non_idempotent: bool,
    /// `invalid_header`: the answer cannot be made sense of.
    pub invalid_header: bool,
    /// `http_503` and the like, as bits of [`RETRY_STATUSES`].
    statuses: u8,
    /// `proxy-next-upstream-tries`: attempts in total, first one included. 0 means one per endpoint.
    pub tries: u32,
}

/// The statuses nginx knows in `proxy_next_upstream`.
const RETRY_STATUSES: [u16; 7] = [500, 502, 503, 504, 403, 404, 429];

/// ingress-nginx default for `proxy-next-upstream-tries`.
pub const DEFAULT_NEXT_UPSTREAM_TRIES: u32 = 3;

impl NextUpstream {
    /// Whether attempt number `attempts + 1` is still allowed with `endpoints` endpoints.
    pub fn allows(&self, attempts: usize, endpoints: usize) -> bool {
        let cap = if self.tries == 0 { endpoints } else { self.tries as usize };
        attempts < cap.min(endpoints.max(1))
    }

    /// Whether an answer with `status` is a reason to ask another endpoint.
    #[inline]
    pub fn status(&self, status: u16) -> bool {
        // Asked of every answer, and hardly ever set.
        self.statuses != 0 && self.lists(status)
    }

    #[cold]
    fn lists(&self, status: u16) -> bool {
        RETRY_STATUSES.iter().position(|s| *s == status).is_some_and(|bit| self.statuses & 1 << bit != 0)
    }

    /// From here on an answer is taken whatever its status.
    pub fn accept_any_status(&mut self) {
        self.statuses = 0;
    }

    /// One attempt, whatever comes of it.
    pub fn never() -> Self {
        Self { error: false, timeout: false, tries: 1, ..Self::default() }
    }
}

impl Default for NextUpstream {
    fn default() -> Self {
        Self { error: true, timeout: true, non_idempotent: false, invalid_header: false, statuses: 0, tries: DEFAULT_NEXT_UPSTREAM_TRIES }
    }
}

impl NextUpstream {
    /// What is not known is left out; [`Self::unknown`] names it.
    pub fn parse(value: &str) -> Self {
        let mut out = Self { error: false, timeout: false, ..Self::default() };
        for word in words(value) {
            match word {
                "error" => out.error = true,
                "timeout" => out.timeout = true,
                "non_idempotent" => out.non_idempotent = true,
                "invalid_header" => out.invalid_header = true,
                "off" => return Self { tries: out.tries, ..Self::never() },
                _ => out.statuses |= status_bit(word).unwrap_or(0),
            }
        }
        out
    }

    /// The words in `value` that nginx does not have. (`updating` is about its cache.)
    pub fn unknown(value: &str) -> Vec<&str> {
        let known = ["error", "timeout", "non_idempotent", "invalid_header", "updating", "off"];
        words(value).filter(|word| !known.contains(word) && status_bit(word).is_none()).collect()
    }
}

fn words(value: &str) -> impl Iterator<Item = &str> {
    value.split(|c: char| c.is_whitespace() || c == ',').filter(|word| !word.is_empty())
}

fn status_bit(word: &str) -> Option<u8> {
    let status: u16 = word.strip_prefix("http_")?.parse().ok()?;
    RETRY_STATUSES.iter().position(|s| *s == status).map(|bit| 1 << bit)
}

#[derive(Clone)]
pub struct Canary {
    pub backend: String,
    /// Counted under the canary Ingress, as on ingress-nginx.
    pub metrics: Arc<crate::metrics::RouteMetrics>,
    pub weight: u32,
    pub header: Option<String>,
    pub header_value: Option<String>,
}

impl Canary {
    /// ingress-nginx precedence: `canary-by-header` (with `canary-by-header-value`), then
    /// `canary-weight`. `header` is the request's value of the canary header, if any.
    /// `roll` returns a number in 0..100 and is only called when the weight decides.
    pub fn pick(&self, header: Option<&str>, roll: impl FnOnce() -> u32) -> bool {
        if self.header.is_some() {
            match (header, self.header_value.as_deref()) {
                (Some(got), Some(want)) if got == want => return true,
                (Some(_), Some(_)) => {}
                (Some("always"), None) => return true,
                (Some("never"), None) => return false,
                _ => {}
            }
        }
        match self.weight {
            0 => false,
            w if w >= 100 => true,
            w => roll() < w,
        }
    }

    /// A roll shared by both engines, so weights hold across requests. Steps of 61 visit
    /// all of 0..100 in an order that spreads any weight evenly.
    pub fn roll() -> u32 {
        static CURSOR: AtomicUsize = AtomicUsize::new(0);
        (CURSOR.fetch_add(1, Ordering::Relaxed) % 100 * 61 % 100) as u32
    }
}

#[derive(Debug, Clone)]
pub struct Affinity {
    pub cookie: String,
    /// `session-cookie-max-age`; without it the cookie is a session cookie, as in ingress-nginx.
    pub max_age: Option<u64>,
    /// The cookie's `Path`: the route's own, as in ingress-nginx.
    pub path: String,
}

impl Affinity {
    /// The Set-Cookie value that pins a client to `value` (the chosen endpoint).
    /// `secure`: the client came over HTTPS, so the cookie stays there.
    pub fn set_cookie(&self, value: &str, secure: bool) -> String {
        let mut out = format!("{}={value}; Path={}", self.cookie, self.path);
        if secure {
            out.push_str("; Secure");
        }
        out.push_str("; HttpOnly");
        if let Some(age) = self.max_age {
            out.push_str(&format!("; Max-Age={age}"));
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct Cors {
    /// `*`, origins, or `https://*.example.com` for any one label.
    pub allow_origins: Vec<String>,
    pub allow_methods: String,
    pub allow_headers: String,
    pub expose_headers: String,
    pub max_age: String,
    pub allow_credentials: bool,
}

impl Cors {
    /// Origins from `cors-allow-origin`, separated by commas.
    pub fn parse_origins(list: &str) -> Vec<String> {
        list.split(',').map(|origin| origin.trim().to_ascii_lowercase()).filter(|origin| !origin.is_empty()).collect()
    }

    /// What `access-control-allow-origin` says to a request from `origin`; browsers accept
    /// `*` or that one origin, never a list. `None`: this origin gets no CORS headers.
    pub fn allowed(&self, origin: Option<&str>) -> Option<String> {
        if self.allow_origins.iter().any(|allowed| allowed == "*") {
            return Some("*".into());
        }
        let origin = origin?;
        let asked = origin.to_ascii_lowercase();
        let matches = |allowed: &String| match allowed.split_once("*.") {
            None => *allowed == asked,
            Some((scheme, domain)) => asked
                .strip_prefix(scheme)
                .and_then(|host| host.strip_suffix(domain)?.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        };
        self.allow_origins.iter().any(matches).then(|| origin.to_string())
    }

    /// The headers for a response to `origin`.
    pub fn headers(&self, origin: Option<&str>) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if let Some(allowed) = self.allowed(origin) {
            out.push(("access-control-allow-origin", allowed));
            out.push(("access-control-allow-methods", self.allow_methods.clone()));
            out.push(("access-control-allow-headers", self.allow_headers.clone()));
            out.push(("access-control-max-age", self.max_age.clone()));
            if !self.expose_headers.is_empty() {
                out.push(("access-control-expose-headers", self.expose_headers.clone()));
            }
            if self.allow_credentials {
                out.push(("access-control-allow-credentials", "true".into()));
            }
        }
        if !self.allow_origins.iter().any(|allowed| allowed == "*") {
            // Caches must not give one origin's answer to another.
            out.push(("vary", "Origin".into()));
        }
        out
    }
}

/// Whether a client's header reaches the backend. As on nginx, names with anything but
/// letters, digits and dashes do not: applications behind CGI-style interfaces (WSGI, Rack,
/// PHP) read `X_Real_IP` and `X-Real-IP` as one variable, so a client could speak for the
/// proxy. With `underscores` other names pass, but still none that reads as one of ours.
pub fn forwards_header(name: &str, underscores: bool) -> bool {
    if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return true;
    }
    let ours = [
        "x-real-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "x-forwarded-scheme",
        "x-scheme",
        "authorization",
        "host",
    ];
    let dashed = || name.bytes().map(|b| if b.is_ascii_alphanumeric() { b.to_ascii_lowercase() } else { b'-' });
    underscores && !ours.iter().any(|known| known.bytes().eq(dashed()))
}

/// Headers of ours that join the backend's instead of replacing them.
pub fn adds_to_upstream(name: &str) -> bool {
    name.eq_ignore_ascii_case("set-cookie") || name.eq_ignore_ascii_case("vary")
}

impl Default for Cors {
    fn default() -> Self {
        Self {
            allow_origins: vec!["*".into()],
            allow_methods: "GET, PUT, POST, DELETE, PATCH, OPTIONS".into(),
            allow_headers: "DNT,Keep-Alive,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,Authorization"
                .into(),
            expose_headers: String::new(),
            max_age: "1728000".into(),
            allow_credentials: true,
        }
    }
}

#[derive(Clone)]
pub enum Password {
    Plain(String),
    Bcrypt(String),
    /// `$apr1$` MD5-crypt, the default of Apache `htpasswd`.
    Apr1 {
        salt: String,
        digest: String,
    },
    /// `{SHA}` base64 SHA-1.
    Sha1(String),
}

/// bcrypt passwords that verified before, so only a login's first request pays for the
/// hash. Keyed by a salted SHA-256 of the hash and the password: a changed hash misses.
struct VerifiedLogins {
    salt: [u8; 32],
    seen: std::sync::RwLock<std::collections::HashSet<[u8; 32]>>,
}

/// Most remembered logins. Only correct passwords are remembered; when full, start over.
const VERIFIED_LOGINS_CAP: usize = 10_000;

impl VerifiedLogins {
    /// `None` without a random salt: logins still work, each paying for its hash.
    fn get() -> Option<&'static Self> {
        static LOGINS: OnceCell<Option<VerifiedLogins>> = OnceCell::new();
        LOGINS
            .get_or_init(|| {
                let mut salt = [0u8; 32];
                match openssl::rand::rand_bytes(&mut salt) {
                    Ok(()) => Some(Self { salt, seen: Default::default() }),
                    Err(err) => {
                        log::error!("no random numbers, so bcrypt logins are not remembered: {err}");
                        None
                    }
                }
            })
            .as_ref()
    }

    fn key(&self, hash: &str, pass: &str) -> [u8; 32] {
        let mut h = openssl::sha::Sha256::new();
        h.update(&self.salt);
        h.update(&(hash.len() as u64).to_le_bytes());
        h.update(hash.as_bytes());
        h.update(pass.as_bytes());
        h.finish()
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.seen.read().unwrap_or_else(|e| e.into_inner()).contains(key)
    }

    fn insert(&self, key: [u8; 32]) {
        let mut seen = self.seen.write().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= VERIFIED_LOGINS_CAP {
            seen.clear();
        }
        seen.insert(key);
    }
}

/// The digest part of an `$apr1$` hash (MD5-crypt with the `$apr1$` magic).
fn apr1_digest(pw: &[u8], salt: &[u8]) -> String {
    use md5::{Digest, Md5};
    const MAGIC: &[u8] = b"$apr1$";
    const ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let salt = &salt[..salt.len().min(8)];
    let alt = {
        let mut h = Md5::new();
        h.update(pw);
        h.update(salt);
        h.update(pw);
        h.finalize()
    };
    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(MAGIC);
    ctx.update(salt);
    let mut left = pw.len();
    while left > 0 {
        ctx.update(&alt[..left.min(16)]);
        left = left.saturating_sub(16);
    }
    let mut i = pw.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&pw[..1]);
        }
        i >>= 1;
    }
    let mut fin: [u8; 16] = ctx.finalize().into();
    for round in 0..1000 {
        let mut h = Md5::new();
        if round & 1 == 1 {
            h.update(pw);
        } else {
            h.update(fin);
        }
        if round % 3 != 0 {
            h.update(salt);
        }
        if round % 7 != 0 {
            h.update(pw);
        }
        if round & 1 == 1 {
            h.update(fin);
        } else {
            h.update(pw);
        }
        fin = h.finalize().into();
    }
    let mut out = String::with_capacity(22);
    let mut push = |mut v: u32, n: usize| {
        for _ in 0..n {
            out.push(ITOA64[(v & 0x3f) as usize] as char);
            v >>= 6;
        }
    };
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        push((u32::from(fin[a]) << 16) | (u32::from(fin[b]) << 8) | u32::from(fin[c]), 4);
    }
    push(u32::from(fin[11]), 2);
    out
}

#[derive(Clone)]
pub struct BasicAuth {
    pub realm: String,
    pub users: Vec<(String, Password)>,
}

impl BasicAuth {
    pub fn from_htpasswd(body: &str) -> Self {
        let mut users = Vec::new();
        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((user, hash)) = line.split_once(':') else {
                continue;
            };
            let password = if hash.starts_with("$2") {
                Password::Bcrypt(hash.to_string())
            } else if let Some(rest) = hash.strip_prefix("$apr1$") {
                // `htpasswd`'s default: MD5-crypt, `$apr1$<salt>$<digest>`.
                match rest.split_once('$') {
                    Some((salt, digest)) => Password::Apr1 { salt: salt.to_string(), digest: digest.to_string() },
                    None => continue,
                }
            } else if let Some(b64) = hash.strip_prefix("{SHA}") {
                Password::Sha1(b64.to_string())
            } else {
                Password::Plain(hash.to_string())
            };
            users.push((user.to_string(), password));
        }
        Self { realm: "ingress".into(), users }
    }

    /// Check an `Authorization` header. May take a whole bcrypt hash (tens to hundreds of
    /// milliseconds): event loops call [`BasicAuth::check_quick`] first.
    pub fn check(&self, header: Option<&str>) -> bool {
        self.check_quick(header).unwrap_or_else(|| {
            let Some((user, pass)) = header.and_then(credentials) else {
                return false;
            };
            self.users.iter().any(|(name, secret)| match secret {
                Password::Bcrypt(hash) if *name == user => {
                    let ok = bcrypt::verify(&pass, hash).unwrap_or(false);
                    if let (true, Some(logins)) = (ok, VerifiedLogins::get()) {
                        logins.insert(logins.key(hash, &pass));
                    }
                    ok
                }
                _ => false,
            })
        })
    }

    /// The answer when it is cheap to compute. `None`: only a bcrypt hash can tell.
    pub fn check_quick(&self, header: Option<&str>) -> Option<bool> {
        let Some((user, pass)) = header.and_then(credentials) else {
            return Some(false);
        };
        let mut slow = false;
        for (_, secret) in self.users.iter().filter(|(name, _)| *name == user) {
            let ok = match secret {
                Password::Plain(expected) => ct_eq(expected.as_bytes(), pass.as_bytes()),
                Password::Bcrypt(hash) => {
                    let known = VerifiedLogins::get().is_some_and(|logins| logins.contains(&logins.key(hash, &pass)));
                    slow |= !known;
                    known
                }
                Password::Apr1 { salt, digest } => ct_eq(apr1_digest(pass.as_bytes(), salt.as_bytes()).as_bytes(), digest.as_bytes()),
                Password::Sha1(expected) => {
                    use sha1::Digest;
                    let got = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sha1::Sha1::digest(pass.as_bytes()));
                    ct_eq(got.as_bytes(), expected.as_bytes())
                }
            };
            if ok {
                return Some(true);
            }
        }
        (!slow).then_some(false)
    }
}

/// User and password from an `Authorization: Basic` value.
fn credentials(header: &str) -> Option<(String, String)> {
    let (scheme, encoded) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded.trim()).ok()?;
    let (user, pass) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub rps: Option<u32>,
    pub rpm: Option<u32>,
    pub connections: Option<u32>,
    /// ingress-nginx `limit-burst-multiplier`: burst = rate × this. Default 5.
    pub burst_multiplier: Option<u32>,
}

/// ingress-nginx's default `limit-burst-multiplier`.
pub const DEFAULT_BURST_MULTIPLIER: u32 = 5;

const RATE_SHARDS: usize = 16;
/// Expired clients are purged from a shard once it holds this many.
const RATE_PURGE_AT: usize = 4_096;
/// Above this many live clients in a shard, new clients are let through untracked
/// rather than growing memory without bound.
const RATE_SHARD_CAP: usize = 65_536;

/// A request rate per client IP, as ingress-nginx's `limit_req_zone $binary_remote_addr`
/// with `burst` and `nodelay`: `rate` per `period`, plus `burst` requests at once, then
/// one every `period / rate`. Implemented as GCRA: per client only the time the bucket
/// is next empty ("theoretical arrival time") is kept.
pub struct RateLimit {
    interval_us: u64,
    tolerance_us: u64,
    shards: Vec<std::sync::Mutex<HashMap<IpAddr, u64>>>,
}

impl RateLimit {
    pub fn new(period_ms: u64, rate: u32, burst_multiplier: u32) -> Self {
        let rate = u64::from(rate.max(1));
        let interval_us = (period_ms * 1_000 / rate).max(1);
        let burst = rate * u64::from(burst_multiplier);
        Self {
            interval_us,
            tolerance_us: burst * interval_us,
            shards: (0..RATE_SHARDS).map(|_| std::sync::Mutex::new(HashMap::new())).collect(),
        }
    }

    fn shard(&self, client: IpAddr) -> std::sync::MutexGuard<'_, HashMap<IpAddr, u64>> {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        client.hash(&mut h);
        self.shards[h.finish() as usize % RATE_SHARDS].lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn allow(&self, client: IpAddr) -> bool {
        self.allow_at(client, mono_ms())
    }

    pub fn allow_at(&self, client: IpAddr, now_ms: u64) -> bool {
        let now = now_ms * 1_000;
        let mut shard = self.shard(client);
        let tat = shard.get(&client).copied().unwrap_or(0).max(now);
        if tat - now > self.tolerance_us {
            return false;
        }
        if !shard.contains_key(&client) && shard.len() >= RATE_PURGE_AT {
            shard.retain(|_, t| *t > now);
            if shard.len() >= RATE_SHARD_CAP {
                return true;
            }
        }
        shard.insert(client, tat + self.interval_us);
        true
    }

    /// Forget clients whose bucket has refilled: they behave exactly like new ones.
    pub fn purge_at(&self, now_ms: u64) {
        let now = now_ms * 1_000;
        for shard in &self.shards {
            shard.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, t| *t > now);
        }
    }

    pub fn tracked(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len()).sum()
    }
}

pub struct LimitState {
    /// What this state was built from. A new plan keeps the state while this is unchanged.
    pub limits: Limits,
    pub rps: Option<RateLimit>,
    pub rpm: Option<RateLimit>,
    /// `limit-connections`: in flight across all clients. ingress-nginx counts per client
    /// IP; not yet here.
    pub connections: AtomicUsize,
    pub connection_max: Option<u32>,
}

impl LimitState {
    pub fn from_limits(limits: Limits) -> Self {
        let multiplier = limits.burst_multiplier.unwrap_or(DEFAULT_BURST_MULTIPLIER);
        Self {
            limits,
            rps: limits.rps.map(|n| RateLimit::new(1_000, n, multiplier)),
            rpm: limits.rpm.map(|n| RateLimit::new(60_000, n, multiplier)),
            connections: AtomicUsize::new(0),
            connection_max: limits.connections,
        }
    }

    /// Admit `client`'s request, or `None` when it is over a limit. Dropping the slot frees
    /// its place under `limit-connections`, on the state it was taken from.
    pub fn acquire(self: &Arc<Self>, client: IpAddr) -> Option<LimitSlot> {
        // The shared count is touched only by routes that need it.
        self.try_acquire(client).then(|| LimitSlot(self.connection_max.map(|_| Arc::clone(self))))
    }

    fn try_acquire(&self, client: IpAddr) -> bool {
        if let Some(max) = self.connection_max {
            let now = self.connections.fetch_add(1, Ordering::Relaxed);
            if now >= max as usize {
                self.connections.fetch_sub(1, Ordering::Relaxed);
                return false;
            }
        }
        if self.rps.as_ref().is_some_and(|l| !l.allow(client)) || self.rpm.as_ref().is_some_and(|l| !l.allow(client)) {
            if self.connection_max.is_some() {
                self.connections.fetch_sub(1, Ordering::Relaxed);
            }
            return false;
        }
        true
    }
}

/// An admitted request. See [`LimitState::acquire`].
pub struct LimitSlot(Option<Arc<LimitState>>);

impl Drop for LimitSlot {
    fn drop(&mut self) {
        if let Some(state) = &self.0 {
            state.connections.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// One request counted against an endpoint for `least_conn`, until dropped.
pub struct InFlight(Arc<AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Endpoint {
    pub addr: SocketAddr,
    pub weight: u32,
    pub fails: AtomicU32,
    pub down_until: AtomicU64,
    /// Requests in flight, counted only under `least_conn`. Shared with the endpoint that
    /// replaces this one when the backend's membership changes.
    pub inflight: Arc<AtomicUsize>,
}

pub struct BackendSet {
    pub id: String,
    pub endpoints: Vec<Endpoint>,
    /// Weighted round-robin ring of indexes into `endpoints`.
    pub ring: Vec<u32>,
    /// Weight that is refused, of the total.
    pub refused: (u64, u64),
    refusals: AtomicU64,
    pub policy: LbPolicy,
    pub max_fails: u32,
    pub fail_timeout: Duration,
    pub cursor: AtomicUsize,
    pub protocol: Protocol,
}

/// Longest ring. Weights that need more slots for their exact shares are rounded to fit.
const MAX_RING: u64 = 4_096;

/// The order endpoints are used in, as indexes. `groups` are `(weight, endpoints)`; each
/// group gets its weight's share, split evenly between its endpoints, and every endpoint's
/// turns are spread over the ring rather than bunched together.
fn weighted_ring(groups: &[(u32, usize)]) -> Vec<u32> {
    fn gcd(a: u64, b: u64) -> u64 {
        if b == 0 {
            a
        } else {
            gcd(b, a % b)
        }
    }
    let used = || groups.iter().filter(|(weight, n)| *weight > 0 && *n > 0).map(|(weight, n)| (u64::from(*weight), *n as u64));
    // Turns per endpoint that give exact shares: weight / n, over a common denominator.
    let common = used().try_fold(1u64, |all, (_, n)| (all / gcd(all, n)).checked_mul(n));
    let exact = common.and_then(|common| used().map(|(weight, n)| weight.checked_mul(common / n)).collect::<Option<Vec<u64>>>());
    let exact = exact.map(|turns| {
        let shared = turns.iter().fold(0, |all, t| gcd(all, *t)).max(1);
        turns.into_iter().map(|t| t / shared).collect::<Vec<u64>>()
    });
    let fits = |turns: &Vec<u64>| turns.iter().zip(used()).map(|(t, (_, n))| t.saturating_mul(n)).fold(0, u64::saturating_add) <= MAX_RING;
    let total: u64 = used().map(|(weight, _)| weight).sum();
    let rounded = || used().map(|(weight, n)| ((weight * MAX_RING + total * n / 2) / (total * n)).max(1)).collect();
    let turns = exact.filter(fits).unwrap_or_else(rounded);

    let mut slots = Vec::new();
    let mut endpoint = 0u32;
    for (turns, (_, n)) in turns.iter().zip(used()) {
        for _ in 0..n {
            slots.extend((0..*turns).map(|turn| ((turn as f64 + 0.5) / *turns as f64, endpoint)));
            endpoint += 1;
        }
    }
    slots.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
    slots.into_iter().map(|(_, endpoint)| endpoint).collect()
}

impl BackendSet {
    pub fn new(id: impl Into<String>, addrs: Vec<SocketAddr>, policy: LbPolicy, protocol: Protocol) -> Self {
        Self::from_groups(id, vec![(1, addrs)], 0, policy, protocol)
    }

    /// Weighted groups. Each `(weight, addrs)` is one backend; weight 0 sends no traffic.
    /// `refused` is the weight of backends that cannot be used: their share of requests is
    /// answered 500 (see [`BackendSet::refuses`]) instead of going to the others.
    pub fn from_groups(
        id: impl Into<String>,
        groups: Vec<(u32, Vec<SocketAddr>)>,
        refused: u32,
        policy: LbPolicy,
        protocol: Protocol,
    ) -> Self {
        let ring = weighted_ring(&groups.iter().map(|(weight, addrs)| (*weight, addrs.len())).collect::<Vec<_>>());
        let total = groups.iter().map(|(weight, _)| u64::from(*weight)).sum::<u64>() + u64::from(refused);
        let endpoints = groups
            .into_iter()
            .filter(|(weight, _)| *weight > 0)
            .flat_map(|(weight, addrs)| addrs.into_iter().map(move |addr| (weight, addr)))
            .map(|(weight, addr)| Endpoint {
                addr,
                weight,
                fails: AtomicU32::new(0),
                down_until: AtomicU64::new(0),
                inflight: Arc::default(),
            })
            .collect();
        Self {
            id: id.into(),
            endpoints,
            ring,
            refused: (u64::from(refused), total),
            refusals: AtomicU64::new(0),
            policy,
            max_fails: 1,
            fail_timeout: Duration::from_secs(10),
            cursor: AtomicUsize::new(0),
            protocol,
        }
    }

    /// Whether this request falls into the share of a backend that cannot be used.
    pub fn refuses(&self) -> bool {
        let (refused, total) = self.refused;
        if refused == 0 {
            return false;
        }
        let turn = self.refusals.fetch_add(1, Ordering::Relaxed) % total;
        (turn + 1) * refused / total != turn * refused / total
    }

    /// Count a request to endpoint `index` until the guard drops. `None` unless the policy
    /// needs the count, so other policies share no counter between threads.
    pub fn track(&self, index: usize) -> Option<InFlight> {
        if self.policy != LbPolicy::LeastConn {
            return None;
        }
        let counter = Arc::clone(&self.endpoints[index].inflight);
        counter.fetch_add(1, Ordering::Relaxed);
        Some(InFlight(counter))
    }

    pub fn healthy(&self, index: usize) -> bool {
        let until = self.endpoints[index].down_until.load(Ordering::Relaxed);
        until == 0 || mono_ms() >= until
    }

    pub fn note_failure(&self, index: usize) {
        let ep = &self.endpoints[index];
        let fails = ep.fails.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= self.max_fails {
            let until = mono_ms().saturating_add(self.fail_timeout.as_millis().min(u128::from(u64::MAX)) as u64);
            ep.down_until.store(until, Ordering::Relaxed);
            ep.fails.store(0, Ordering::Relaxed);
        }
    }

    pub fn note_success(&self, index: usize) {
        let ep = &self.endpoints[index];
        ep.fails.store(0, Ordering::Relaxed);
        ep.down_until.store(0, Ordering::Relaxed);
    }

    pub fn select(&self, hash_key: Option<&[u8]>, tried: &[SocketAddr], sticky: Option<SocketAddr>) -> Option<usize> {
        if self.endpoints.is_empty() {
            return None;
        }
        if let Some(addr) = sticky {
            if let Some(i) = self.endpoints.iter().position(|ep| ep.addr == addr) {
                if self.healthy(i) && !tried.contains(&addr) {
                    return Some(i);
                }
            }
        }
        if self.policy == LbPolicy::RoundRobin && sticky.is_none() && tried.is_empty() {
            if self.ring.is_empty() {
                return None;
            }
            for _ in 0..self.ring.len() {
                let n = self.cursor.fetch_add(1, Ordering::Relaxed);
                let idx = self.ring[n % self.ring.len()] as usize;
                if self.healthy(idx) {
                    return Some(idx);
                }
            }
        }
        let healthy: Vec<usize> =
            (0..self.endpoints.len()).filter(|i| self.healthy(*i) && !tried.contains(&self.endpoints[*i].addr)).collect();
        let pool = if healthy.is_empty() {
            (0..self.endpoints.len()).filter(|i| !tried.contains(&self.endpoints[*i].addr)).collect::<Vec<_>>()
        } else {
            healthy
        };
        if pool.is_empty() {
            return None;
        }
        let index = match &self.policy {
            LbPolicy::LeastConn => {
                // Start somewhere else each time, so endpoints that tie take turns.
                let mut pool = pool;
                let turn = self.cursor.fetch_add(1, Ordering::Relaxed) % pool.len();
                pool.rotate_left(turn);
                pool.into_iter().min_by_key(|i| self.endpoints[*i].inflight.load(Ordering::Relaxed))?
            }
            LbPolicy::Hash(_) => {
                // Rendezvous hashing: each key ranks the endpoints and takes the first. When
                // one comes or goes, only the keys that rank it first move.
                let key = fnv1a(hash_key.unwrap_or(b""));
                pool.into_iter().max_by_key(|i| mix(key ^ fnv1a(self.endpoints[*i].addr.to_string().as_bytes())))?
            }
            LbPolicy::RoundRobin => pool[self.cursor.fetch_add(1, Ordering::Relaxed) % pool.len()],
        };
        Some(index)
    }
}

/// Spread the bits of `x` (the SplitMix64 finaliser), so similar inputs rank differently.
pub(crate) fn mix(x: u64) -> u64 {
    let x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Hot-swappable backend membership. Endpoint updates replace the inner set only.
pub struct BackendHandle {
    pub set: ArcSwap<BackendSet>,
}

impl BackendHandle {
    pub fn new(set: BackendSet) -> Arc<Self> {
        Arc::new(Self { set: ArcSwap::from_pointee(set) })
    }
}

#[derive(Clone)]
pub enum PathKind {
    Exact(String),
    Prefix(String),
    Regex(Regex),
}

#[derive(Clone)]
pub struct PathRule {
    pub kind: PathKind,
    pub path_label: String,
    pub backend: String,
    pub rewrite: Option<String>,
    pub app_root: Option<String>,
    pub force_ssl_redirect: bool,
    pub ssl_redirect: Option<bool>,
    pub connect_timeout: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub send_timeout: Option<Duration>,
    pub body_limit: Option<usize>,
    pub next_upstream: NextUpstream,
    /// `proxy-buffer-size`: the largest upstream response head the port-80 engine accepts.
    pub proxy_buffer_size: Option<usize>,
    /// `proxy-ssl-verify: on`: check HTTPS/gRPCS upstream certificates. nginx's default is off.
    pub proxy_ssl_verify: bool,
    pub canary: Option<Canary>,
    pub affinity: Option<Affinity>,
    pub cors: Option<Cors>,
    pub whitelist: Vec<IpNet>,
    pub denylist: Vec<IpNet>,
    pub auth: Option<Arc<BasicAuth>>,
    /// `auth-url`: a service that says who gets in.
    pub external: Option<Arc<ExternalAuth>>,
    /// `satisfy: any`: one of address, password and that service is enough.
    pub satisfy_any: bool,
    /// `permanent-redirect` or `temporal-redirect`.
    pub elsewhere: Option<Elsewhere>,
    /// Listed in `no-auth-locations`.
    pub open: bool,
    /// The Ingress asks for access control that cannot be enforced (missing auth Secret,
    /// invalid allow list): answer 503, as ingress-nginx does, rather than serve it open.
    pub denied: bool,
    /// Exact header matches. Every pair must be present. Names are case-insensitive.
    pub headers: Vec<(String, String)>,
    pub request_headers: HeaderMod,
    pub redirect: Option<RequestRedirect>,
    pub ingress: String,
    pub namespace: String,
    pub service: String,
    pub limits: Arc<LimitState>,
    /// Resolved here so the request path does not look up label strings.
    pub metrics: Arc<crate::metrics::RouteMetrics>,
}

pub struct HostRoute {
    pub name: String,
    /// `namespace/name` of the Gateway that owns this table. Empty for Ingress.
    pub gateway: String,
    pub tls: bool,
    /// Gateway `*.example.com` matches every name under that suffix. Ingress wildcards stay one label.
    pub multi_label: bool,
    /// `auth-tls-secret`: clients show a certificate.
    pub client_auth: Option<HostClientAuth>,
    pub paths: Vec<PathRule>,
}

impl HostRoute {
    /// Another Ingress has its say. The first that asks for certificates decides for all paths
    /// of the host, as on ingress-nginx.
    pub fn asks(&mut self, auth: Option<&HostClientAuth>) {
        if self.client_auth.is_none() {
            self.client_auth = auth.cloned();
        }
    }
}

#[derive(Clone)]
pub enum HostClientAuth {
    Asked(Arc<ClientAuth>),
    /// `auth-tls-verify-client: off`. The backend is still told that nobody was checked.
    Off,
    /// It cannot be enforced, so nobody gets in: 403 for the whole host, as on ingress-nginx.
    Broken,
}

impl HostClientAuth {
    /// Who asks, over TLS. `conn` is missing on a connection from before certificates were
    /// asked for.
    pub fn judge(&self, conn: Option<&ClientCert>, sni_is_ours: bool) -> Result<Arc<Shown>, Refusal> {
        match (self, conn) {
            (Self::Broken, _) => Err(Refusal::Broken),
            (Self::Off, _) => Ok(Shown::nobody()),
            (Self::Asked(auth), Some(conn)) => conn.judge(auth, sni_is_ours),
            (Self::Asked(_), None) => Err(Refusal::Misdirected),
        }
    }

    /// Without TLS nobody can show a certificate. ingress-nginx lets everybody in then; here
    /// only `open` paths are, on which certificates for the host are renewed.
    pub fn judge_cleartext(&self, open: bool) -> Result<Arc<Shown>, Refusal> {
        match self {
            Self::Broken => Err(Refusal::Broken),
            Self::Asked(auth) if !open => auth.judge(true, None, &[]).map(Arc::new),
            _ => Ok(Shown::nobody()),
        }
    }

    /// Where to send a client without a good certificate.
    pub fn error_page(&self, refusal: Refusal) -> Option<&str> {
        match self {
            Self::Asked(auth) if refusal == Refusal::Certificate => auth.error_page.as_deref(),
            _ => None,
        }
    }
}

pub struct Plan {
    pub ssl_redirect: bool,
    /// `http-redirect-code`: how clients are sent to HTTPS, or to the host with or without `www.`.
    pub redirect_code: u16,
    /// `from-to-www-redirect`: hosts that only lead to another.
    pub www: HashMap<String, String>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub send_timeout: Duration,
    pub body_limit: usize,
    /// ConfigMap `proxy-buffer-size`; ingress-nginx defaults to 4k.
    pub proxy_buffer_size: usize,
    pub https_port: u16,
    /// nginx's `send_timeout` for HTTP/2 clients: how long one may go without taking any of
    /// its answer. The HTTP/1 engine has its own.
    pub client_send_timeout: Duration,
    /// nginx's `keepalive_timeout` for HTTP/2 clients. Read once, at the start.
    pub client_idle_timeout: Duration,
    /// ConfigMap `enable-underscores-in-headers`. See [`forwards_header`].
    pub underscores_in_headers: bool,
    /// `Strict-Transport-Security` for HTTPS responses, from the ConfigMap's `hsts` keys.
    pub hsts: Option<String>,
    /// Whom to believe about the client when a proxy stands in between.
    pub real_ip: RealIp,
    pub blocked: Blocked,
    /// Some host has [`HostRoute::client_auth`].
    pub asks_for_certificates: bool,
    /// Whether `auth-url` may lead to this machine itself, for tests.
    pub local_services: bool,
    pub exact_hosts: HashMap<String, Vec<usize>>,
    pub hosts: Vec<HostRoute>,
    /// `(suffix without the star, host index, multi-label)`, longest suffix first.
    pub wildcards: Vec<(String, usize, bool)>,
    /// Aliases that are patterns, after all wildcards.
    pub host_patterns: Vec<(regex::Regex, usize)>,
    pub catch_alls: Vec<usize>,
    /// Local address a Gateway answers on. A connection to that address only sees that Gateway.
    pub gateway_ips: HashMap<IpAddr, String>,
    pub certs: HashMap<String, Arc<CertifiedKey>>,
    pub default_cert: Option<Arc<CertifiedKey>>,
    pub backends: HashMap<String, Arc<BackendHandle>>,
}

impl Plan {
    /// What clients have to show on a connection opened for `sni`.
    pub fn client_auth_for(&self, sni: &str) -> Option<&Arc<ClientAuth>> {
        if !self.asks_for_certificates {
            return None;
        }
        match self.hosts.get(self.find_host(sni)?)?.client_auth.as_ref()? {
            HostClientAuth::Asked(auth) => Some(auth),
            HostClientAuth::Off | HostClientAuth::Broken => None,
        }
    }

    pub fn empty() -> Self {
        Self {
            ssl_redirect: true,
            redirect_code: 308,
            www: HashMap::new(),
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
            send_timeout: Duration::from_secs(60),
            body_limit: 1024 * 1024,
            proxy_buffer_size: 4 * 1024,
            https_port: 443,
            client_send_timeout: Duration::from_secs(60),
            client_idle_timeout: Duration::from_secs(75),
            underscores_in_headers: false,
            hsts: None,
            real_ip: RealIp::default(),
            blocked: Blocked::default(),
            asks_for_certificates: false,
            local_services: false,
            exact_hosts: HashMap::new(),
            hosts: Vec::new(),
            wildcards: Vec::new(),
            host_patterns: Vec::new(),
            catch_alls: Vec::new(),
            gateway_ips: HashMap::new(),
            certs: HashMap::new(),
            default_cert: None,
            backends: HashMap::new(),
        }
    }

    pub fn cert_for(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let sni = sni.to_ascii_lowercase();
        if let Some(cert) = self.certs.get(&sni) {
            return Some(Arc::clone(cert));
        }
        for (suffix, _, multi_label) in &self.wildcards {
            if host_matches_wildcard(&sni, suffix, *multi_label) {
                if let Some(cert) = self.certs.get(&format!("*.{suffix}")) {
                    return Some(Arc::clone(cert));
                }
            }
        }
        if let Some((_, idx)) = self.host_patterns.iter().find(|(pattern, _)| pattern.is_match(&sni)) {
            if let Some(cert) = self.hosts.get(*idx).and_then(|host| self.certs.get(&host.name)) {
                return Some(Arc::clone(cert));
            }
        }
        self.default_cert.clone()
    }

    /// Where a host of [`Plan::www`] sends its clients.
    #[inline]
    pub fn other_www(&self, host: &str, from: &Origin, target: &str) -> Option<String> {
        if self.www.is_empty() {
            None
        } else {
            self.look_up_www(host, from, target)
        }
    }

    #[cold]
    fn look_up_www(&self, host: &str, from: &Origin, target: &str) -> Option<String> {
        let to = self.www.get(&bare_host(host))?;
        let usual = if from.scheme == "https" { "443" } else { "80" };
        let port = if from.port == usual { String::new() } else { format!(":{}", from.port) };
        Some(format!("{}://{to}{port}{target}", from.scheme))
    }

    pub fn gateway_for(&self, ip: IpAddr) -> Option<&str> {
        self.gateway_ips.get(&ip).map(String::as_str)
    }

    pub fn find_host(&self, host: &str) -> Option<usize> {
        self.find_host_on(None, host)
    }

    /// `gateway` is `namespace/name`. `None` searches every table. An empty owner is Ingress and stays visible.
    pub fn find_host_on(&self, gateway: Option<&str>, host: &str) -> Option<usize> {
        let host = bare_host(host);
        if let Some(indexes) = self.exact_hosts.get(&host) {
            if let Some(idx) = self.pick(indexes, gateway) {
                return Some(idx);
            }
        }
        for (suffix, idx, multi_label) in &self.wildcards {
            if self.gateway_visible(*idx, gateway) && host_matches_wildcard(&host, suffix, *multi_label) {
                return Some(*idx);
            }
        }
        if let Some((_, idx)) =
            self.host_patterns.iter().find(|(pattern, idx)| self.gateway_visible(*idx, gateway) && pattern.is_match(&host))
        {
            return Some(*idx);
        }
        for idx in &self.catch_alls {
            if self.gateway_visible(*idx, gateway) {
                return Some(*idx);
            }
        }
        None
    }

    fn pick(&self, indexes: &[usize], gateway: Option<&str>) -> Option<usize> {
        let mut ingress = None;
        for idx in indexes {
            let owner = self.hosts.get(*idx).map(|host| host.gateway.as_str()).unwrap_or("");
            match gateway {
                None => return Some(*idx),
                Some(want) if owner == want => return Some(*idx),
                Some(_) if owner.is_empty() => ingress = Some(*idx),
                _ => {}
            }
        }
        ingress
    }

    fn gateway_visible(&self, idx: usize, gateway: Option<&str>) -> bool {
        let owner = self.hosts.get(idx).map(|host| host.gateway.as_str()).unwrap_or("");
        match gateway {
            None => true,
            Some(want) => owner.is_empty() || owner == want,
        }
    }
}

fn host_matches_wildcard(host: &str, suffix: &str, multi_label: bool) -> bool {
    let Some(label) = host.strip_suffix(suffix) else {
        return false;
    };
    let Some(label) = label.strip_suffix('.') else {
        return false;
    };
    !label.is_empty() && (multi_label || !label.contains('.'))
}

#[derive(Debug)]
pub struct RouteMatch {
    pub host_idx: usize,
    pub path_idx: Option<usize>,
    pub backend_id: String,
    pub captures: Vec<String>,
}

pub fn match_request(plan: &Plan, host: &str, path: &str) -> Option<RouteMatch> {
    match_http(plan, host, path, &[])
}

pub fn match_http(plan: &Plan, host: &str, path: &str, headers: &[(&str, &str)]) -> Option<RouteMatch> {
    match_on(plan, None, host, path, headers)
}

pub fn match_on(plan: &Plan, gateway: Option<&str>, host: &str, path: &str, headers: &[(&str, &str)]) -> Option<RouteMatch> {
    let host_idx = plan.find_host_on(gateway, host)?;
    let route = &plan.hosts[host_idx];
    let (path_idx, captures) = best_path(&route.paths, path, headers)?;
    let backend_id = route.paths[path_idx].backend.clone();
    Some(RouteMatch { host_idx, path_idx: Some(path_idx), backend_id, captures })
}

fn headers_match(want: &[(String, String)], have: &[(&str, &str)]) -> bool {
    want.iter().all(|(name, value)| {
        have.iter().any(|(have_name, have_value)| have_name.eq_ignore_ascii_case(name) && *have_value == value.as_str())
    })
}

fn best_path(paths: &[PathRule], path: &str, headers: &[(&str, &str)]) -> Option<(usize, Vec<String>)> {
    let mut best: Option<(usize, i64, Vec<String>)> = None;
    for (idx, rule) in paths.iter().enumerate() {
        if !headers_match(&rule.headers, headers) {
            continue;
        }
        let (score, captures) = match &rule.kind {
            PathKind::Exact(exact) if exact == path => (3_000_000_000 + rule.headers.len() as i64, Vec::new()),
            PathKind::Regex(re) => {
                let Some(caps) = re.captures(path) else {
                    continue;
                };
                let captures = (0..caps.len()).map(|i| caps.get(i).map(|m| m.as_str().to_string()).unwrap_or_default()).collect();
                // Longest pattern first, the order ingress-nginx writes its locations in.
                (2_000_000_000 + (rule.path_label.len() as i64) * 1_000 + rule.headers.len() as i64, captures)
            }
            PathKind::Prefix(prefix) if prefix_match(path, prefix) => {
                let len = if prefix == "/" { 0 } else { prefix.trim_end_matches('/').len() };
                (1_000_000_000 + (len as i64) * 1_000 + rule.headers.len() as i64, Vec::new())
            }
            _ => continue,
        };
        let replace = best.as_ref().map(|(_, best_score, _)| score > *best_score).unwrap_or(true);
        if replace {
            best = Some((idx, score, captures));
        }
    }
    best.map(|(idx, _, captures)| (idx, captures))
}

pub fn prefix_match(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    let prefix = prefix.trim_end_matches('/');
    if path == prefix {
        return true;
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

/// Percent-encode a decoded path: the bytes nginx escapes when it proxies a rewritten URI.
/// `/` stays. Nothing that comes out can end a request line or a header.
pub fn encode_uri(decoded: &str) -> String {
    let mut out = String::with_capacity(decoded.len());
    push_encoded(&mut out, decoded, false);
    out
}

fn push_encoded(out: &mut String, decoded: &str, in_query: bool) {
    use std::fmt::Write;
    for b in decoded.bytes() {
        let escape = matches!(b, 0..=b' ' | 0x7f..)
            || matches!(b, b'"' | b'#' | b'%' | b'<' | b'>' | b'?' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}')
            || in_query && matches!(b, b'&' | b'+');
        if escape {
            let _ = write!(out, "%{b:02X}");
        } else {
            out.push(b as char);
        }
    }
}

/// Where a `rewrite-target` that is a URL sends the client, as nginx's `rewrite` does with
/// a 302. Only its path takes captures: a client must not choose the host.
pub fn rewrite_redirect(target: &str, captures: &[String], query: &str) -> Option<String> {
    let rest = target.strip_prefix("https://").or_else(|| target.strip_prefix("http://"))?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if authority.is_empty() || authority.contains('$') {
        return None;
    }
    let base = &target[..target.len() - path.len()];
    Some(format!("{base}{}", apply_rewrite(path, captures, query)))
}

/// The upstream target for `rewrite-target` `target`: `$1`… replaced by captures from the
/// decoded path, encoded again, then the client's `query`. As in nginx, arguments in
/// `target` come before the client's, and a trailing `?` drops the client's.
pub fn apply_rewrite(target: &str, captures: &[String], query: &str) -> String {
    let mut out = String::with_capacity(target.len() + query.len() + 1);
    if !target.starts_with('/') {
        out.push('/');
    }
    let mut in_query = false;
    let mut chars = target.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek().and_then(|d| d.to_digit(10))) {
            ('$', Some(n)) => {
                chars.next();
                let cap = captures.get(n as usize).map_or("", String::as_str);
                // `$1` right at the start may bring its own slash.
                let cap = if out == "/" && !target.starts_with('/') { cap.strip_prefix('/').unwrap_or(cap) } else { cap };
                push_encoded(&mut out, cap, in_query);
            }
            _ if c.is_ascii_graphic() => {
                in_query |= c == '?';
                out.push(c);
            }
            // Written by the Ingress author, so `%` is kept above; only unsafe characters are encoded.
            _ => push_encoded(&mut out, c.encode_utf8(&mut [0; 4]), in_query),
        }
    }
    if out.ends_with('?') {
        out.pop();
    } else if !query.is_empty() {
        out.push(if in_query { '&' } else { '?' });
        out.push_str(query);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    #[test]
    fn rate_limits_are_per_client_ip() {
        // limit-rpm 5, limit-burst-multiplier 1: like nginx, burst + 1 pass at once.
        let limit = RateLimit::new(60_000, 5, 1);
        let t = 1_000_000;
        assert_eq!((0..10).filter(|_| limit.allow_at(ip(1), t)).count(), 6, "client 1: rate plus burst");
        assert!(limit.allow_at(ip(2), t), "another client is not affected");
        assert_eq!((0..10).filter(|_| limit.allow_at(ip(2), t)).count(), 5);
    }

    #[test]
    fn a_limited_client_recovers_at_the_rate() {
        let limit = RateLimit::new(60_000, 5, 1);
        let t = 1_000_000;
        while limit.allow_at(ip(1), t) {}
        assert!(!limit.allow_at(ip(1), t + 11_000), "5 per minute: one request every 12 s");
        assert!(limit.allow_at(ip(1), t + 12_000));
        assert!(!limit.allow_at(ip(1), t + 12_000));
        assert_eq!((0..10).filter(|_| limit.allow_at(ip(1), t + 600_000)).count(), 6, "idle long enough: full burst again");
    }

    #[test]
    fn burst_defaults_to_five_times_the_rate() {
        // ingress-nginx limit-burst-multiplier defaults to 5.
        let limit = RateLimit::new(1_000, 2, DEFAULT_BURST_MULTIPLIER);
        assert_eq!((0..50).filter(|_| limit.allow_at(ip(1), 5_000)).count(), 11);
    }

    #[test]
    fn idle_clients_are_forgotten() {
        let limit = RateLimit::new(1_000, 10, 1);
        for last in 0..=255 {
            assert!(limit.allow_at(ip(last), 0));
        }
        assert_eq!(limit.tracked(), 256);
        limit.purge_at(10_000);
        assert_eq!(limit.tracked(), 0, "every client is back to a full bucket, so none needs state");
    }

    #[test]
    fn limit_state_applies_rps_and_rpm_per_client() {
        let state = LimitState::from_limits(Limits { rps: None, rpm: Some(1), connections: None, burst_multiplier: Some(1) });
        assert!(state.try_acquire(ip(1)));
        assert!(state.try_acquire(ip(1)), "burst 1: the second request passes");
        assert!(!state.try_acquire(ip(1)));
        assert!(state.try_acquire(ip(2)));
    }

    fn basic(user: &str, pass: &str) -> String {
        format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("{user}:{pass}")))
    }

    #[test]
    fn htpasswd_accepts_nginx_hash_formats() {
        // Vectors from `openssl passwd -apr1 -salt parity secret` and base64(sha1("secret")).
        let auth = BasicAuth::from_htpasswd("md5:$apr1$parity$yi5JV0VIab27W5cWwU5ky/\nsha:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n");
        assert!(auth.check(Some(&basic("md5", "secret"))));
        assert!(!auth.check(Some(&basic("md5", "Secret"))));
        assert!(auth.check(Some(&basic("sha", "secret"))));
        assert!(!auth.check(Some(&basic("sha", "nope"))));
    }

    #[test]
    fn canary_follows_ingress_nginx_precedence() {
        let c = |header: Option<&str>, value: Option<&str>, weight: u32| Canary {
            backend: "c".into(),
            metrics: crate::metrics::route("canary", "ns", "c", "/"),
            weight,
            header: header.map(Into::into),
            header_value: value.map(Into::into),
        };
        let by_header = c(Some("X-Canary"), None, 0);
        assert!(by_header.pick(Some("always"), || 99));
        assert!(!by_header.pick(Some("never"), || 0));
        assert!(!by_header.pick(Some("other"), || 0), "other values fall through to weight 0");
        let header_and_weight = c(Some("X-Canary"), None, 100);
        assert!(header_and_weight.pick(None, || 50), "absent header falls through to the weight");
        assert!(!header_and_weight.pick(Some("never"), || 50));
        let by_value = c(Some("X-Canary"), Some("blue"), 0);
        assert!(by_value.pick(Some("blue"), || 99));
        assert!(!by_value.pick(Some("always"), || 0), "with a header value only that value routes to canary");
        let weighted = c(None, None, 30);
        assert!(weighted.pick(None, || 29));
        assert!(!weighted.pick(None, || 30));
    }

    #[test]
    fn next_upstream_tries_count_the_first_attempt() {
        let three = NextUpstream::default();
        assert!(three.allows(0, 4) && three.allows(2, 4) && !three.allows(3, 4));
        // Never more attempts than endpoints.
        assert!(three.allows(1, 2) && !three.allows(2, 2));
        let unlimited = NextUpstream { tries: 0, ..NextUpstream::default() };
        assert!(unlimited.allows(3, 4) && !unlimited.allows(4, 4));
        let once = NextUpstream { tries: 1, ..NextUpstream::default() };
        assert!(once.allows(0, 4) && !once.allows(1, 4));
    }

    fn rule(kind: PathKind, backend: &str) -> PathRule {
        PathRule {
            kind,
            path_label: "/".into(),
            backend: backend.into(),
            rewrite: None,
            app_root: None,
            force_ssl_redirect: false,
            ssl_redirect: None,
            connect_timeout: None,
            read_timeout: None,
            send_timeout: None,
            body_limit: None,
            next_upstream: NextUpstream::default(),
            proxy_buffer_size: None,
            proxy_ssl_verify: false,
            canary: None,
            affinity: None,
            cors: None,
            whitelist: Vec::new(),
            denylist: Vec::new(),
            external: None,
            satisfy_any: false,
            elsewhere: None,
            open: false,
            auth: None,
            denied: false,
            headers: Vec::new(),
            request_headers: HeaderMod::default(),
            redirect: None,
            ingress: "ing".into(),
            namespace: "ns".into(),
            service: "svc".into(),
            limits: Arc::new(LimitState::from_limits(Limits::default())),
            metrics: crate::metrics::route("ing", "ns", "svc", "/"),
        }
    }

    #[test]
    fn prefix_stops_at_segment_boundary() {
        assert!(prefix_match("/foo", "/foo"));
        assert!(prefix_match("/foo/bar", "/foo"));
        assert!(prefix_match("/foo/", "/foo"));
        assert!(!prefix_match("/foobar", "/foo"));
        assert!(prefix_match("/anything", "/"));
    }

    #[test]
    fn exact_beats_longer_prefix_and_regex_order() {
        let mut plan = Plan::empty();
        plan.hosts.push(HostRoute {
            name: "ex.com".into(),
            gateway: String::new(),
            tls: false,
            multi_label: false,
            client_auth: None,
            paths: vec![
                rule(PathKind::Prefix("/".into()), "root"),
                rule(PathKind::Prefix("/api".into()), "api"),
                rule(PathKind::Exact("/api".into()), "exact"),
                rule(PathKind::Regex(Regex::new(r"^/api/v(?<n>\d+)$").unwrap()), "re"),
            ],
        });
        plan.exact_hosts.insert("ex.com".into(), vec![0]);
        let exact = match_request(&plan, "ex.com", "/api").unwrap();
        assert_eq!(exact.backend_id, "exact");
        let nested = match_request(&plan, "ex.com", "/api/v2").unwrap();
        assert_eq!(nested.backend_id, "re");
        assert_eq!(nested.captures.get(1).map(String::as_str), Some("2"));
        let other = match_request(&plan, "ex.com", "/zzz").unwrap();
        assert_eq!(other.backend_id, "root");
        assert!(match_request(&plan, "other.com", "/api").is_none());
    }

    #[test]
    fn wildcard_host_is_one_label() {
        let mut plan = Plan::empty();
        plan.hosts.push(HostRoute {
            name: "*.ex.com".into(),
            gateway: String::new(),
            tls: true,
            multi_label: false,
            client_auth: None,
            paths: vec![rule(PathKind::Prefix("/".into()), "wild")],
        });
        plan.wildcards.push(("ex.com".into(), 0, false));
        assert!(match_request(&plan, "a.ex.com", "/").is_some());
        assert!(match_request(&plan, "a.b.ex.com", "/").is_none());
        assert!(match_request(&plan, "ex.com", "/").is_none());
    }

    #[test]
    fn header_match_beats_a_broader_exact_rule() {
        let broad = rule(PathKind::Exact("/api".into()), "broad");
        let mut narrow = rule(PathKind::Exact("/api".into()), "narrow");
        narrow.headers.push(("version".into(), "one".into()));
        let mut plan = Plan::empty();
        plan.hosts.push(HostRoute {
            name: "ex.com".into(),
            gateway: String::new(),
            tls: false,
            multi_label: false,
            client_auth: None,
            paths: vec![broad, narrow],
        });
        plan.exact_hosts.insert("ex.com".into(), vec![0]);
        let plain = match_http(&plan, "ex.com", "/api", &[]).unwrap();
        assert_eq!(plain.backend_id, "broad");
        let versioned = match_http(&plan, "ex.com", "/api", &[("Version", "one")]).unwrap();
        assert_eq!(versioned.backend_id, "narrow");
    }

    #[test]
    fn redirect_replaces_prefix_and_omits_the_default_port() {
        let redir = RequestRedirect {
            scheme: Some("https".into()),
            hostname: Some("ex.com".into()),
            path: Some(RedirectPath::Prefix("/svc".into())),
            port: None,
            status: 301,
        };
        let (status, loc) = redirect_location(&redir, "app.example:80", "/api/v1", "q=1", "/api");
        assert_eq!(status, 301);
        assert_eq!(loc, "https://ex.com/svc/v1?q=1");
    }

    #[test]
    fn weighted_groups_keep_their_share() {
        let addr1: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let set = BackendSet::from_groups("g", vec![(1, vec![addr1]), (3, vec![addr2])], 0, LbPolicy::RoundRobin, Protocol::Http);
        assert_eq!(set.ring.iter().filter(|idx| **idx == 0).count(), 1);
        assert_eq!(set.ring.iter().filter(|idx| **idx == 1).count(), 3);
    }

    #[test]
    fn a_group_is_shared_by_all_its_endpoints() {
        assert_eq!(weighted_ring(&[(1, 3)]), [0, 1, 2], "one Service, default weight, three pods");
        assert_eq!(weighted_ring(&[(100, 3)]), [0, 1, 2], "the same shares need the same ring");
        assert_eq!(weighted_ring(&[(0, 2), (5, 2)]), [0, 1], "weight 0 has no endpoints in the set");
        assert_eq!(weighted_ring(&[(1, 0)]), [0u32; 0]);
        // 90/10 between 7 and 3 pods, and shares too fine for the ring.
        for groups in [vec![(90u32, 7usize), (10, 3)], vec![(999_983, 7), (17, 11)], vec![(1_000_000, 97), (1, 89), (333_333, 83)]] {
            let ring = weighted_ring(&groups);
            assert!(ring.len() as u64 <= MAX_RING + 300, "{}", ring.len());
            let total: f64 = groups.iter().map(|(w, _)| f64::from(*w)).sum();
            let mut first = 0u32;
            for (weight, n) in &groups {
                let ends = first..first + *n as u32;
                let share = ring.iter().filter(|e| ends.contains(e)).count() as f64 / ring.len() as f64;
                assert!((share - f64::from(*weight) / total).abs() < 0.03, "{groups:?}: {share}");
                assert!(ends.clone().all(|e| ring.contains(&e)), "every pod gets traffic");
                first = ends.end;
            }
        }
    }

    #[test]
    fn weights_are_spread_not_bunched() {
        let ring = weighted_ring(&[(90, 1), (10, 1)]);
        assert_eq!(ring.len(), 10);
        for weight in [10, 30, 50] {
            let mut rolls: Vec<u32> = (0..100).map(|n| n * 61 % 100).collect();
            let hits: Vec<usize> = (0..100).filter(|n| rolls[*n] < weight).collect();
            assert_eq!(hits.len(), weight as usize);
            assert!(hits.windows(2).all(|w| w[1] - w[0] <= 200 / weight as usize), "{weight}%: {hits:?}");
            rolls.sort_unstable();
            assert_eq!(rolls, (0..100).collect::<Vec<_>>());
        }
    }

    #[test]
    fn an_unusable_backend_keeps_its_share() {
        let set = BackendSet::from_groups("g", vec![(3, vec!["127.0.0.1:1".parse().unwrap()])], 1, LbPolicy::RoundRobin, Protocol::Http);
        assert_eq!((0..400).filter(|_| set.refuses()).count(), 100);
        let all = BackendSet::from_groups("g", vec![], 2, LbPolicy::RoundRobin, Protocol::Http);
        assert!((0..5).all(|_| all.refuses()));
    }

    #[test]
    fn cors_answers_with_the_one_origin_that_asked() {
        let cors = |list: &str| Cors { allow_origins: Cors::parse_origins(list), ..Cors::default() };
        let list = cors("https://a.com, https://*.b.com ,http://C.com");
        for (origin, ok) in [
            ("https://a.com", true),
            ("https://A.com", true),
            ("http://c.com", true),
            ("https://x.b.com", true),
            ("https://b.com", false),
            ("https://x.y.b.com", false),
            ("https://evil.com/.b.com", false),
            ("https://a.com.evil.com", false),
            ("http://x.b.com", false),
        ] {
            assert_eq!(list.allowed(Some(origin)), ok.then(|| origin.to_string()), "{origin}");
        }
        assert_eq!(list.allowed(None), None);
        assert_eq!(list.headers(Some("https://evil.com")), [("vary", "Origin".to_string())]);
        assert_eq!(cors("*").allowed(None).as_deref(), Some("*"));
    }

    #[test]
    fn header_names_that_could_pass_for_ours_are_dropped() {
        for (name, strict, relaxed) in [
            ("X-Real-IP", true, true),
            ("Accept", true, true),
            ("X_Real_IP", false, false),
            ("x_forwarded-for", false, false),
            ("X.Forwarded.Proto", false, false),
            ("AUTHORIZATION", true, true),
            ("user_id", false, true),
            ("X.Trace", false, true),
        ] {
            assert_eq!(forwards_header(name, false), strict, "{name}");
            assert_eq!(forwards_header(name, true), relaxed, "{name} with underscores on");
        }
    }

    #[test]
    fn a_rewrite_to_a_url_is_a_redirect() {
        let caps = ["".to_string(), "a b".to_string()];
        assert_eq!(rewrite_redirect("https://b.example/$1", &caps, "x=1").as_deref(), Some("https://b.example/a%20b?x=1"));
        assert_eq!(rewrite_redirect("http://b.example", &caps, "").as_deref(), Some("http://b.example/"));
        assert_eq!(rewrite_redirect("https://$1/x", &caps, ""), None);
        assert_eq!(rewrite_redirect("/$1", &caps, ""), None);
    }

    #[test]
    fn hashing_moves_only_the_keys_of_what_changed() {
        let addrs: Vec<SocketAddr> = (1..=10).map(|i| SocketAddr::from(([10, 0, 0, i], 80))).collect();
        let pick = |addrs: &[SocketAddr], key: u32| {
            let set = BackendSet::new("b", addrs.to_vec(), LbPolicy::Hash(Template::parse("$remote_addr").unwrap()), Protocol::Http);
            addrs[set.select(Some(&key.to_be_bytes()), &[], None).unwrap()]
        };
        let before: Vec<SocketAddr> = (0..2000).map(|key| pick(&addrs, key)).collect();
        for addr in &addrs {
            let share = before.iter().filter(|a| *a == addr).count();
            assert!((130..=270).contains(&share), "{addr} has {share} of 2000 keys");
        }
        let fewer: Vec<SocketAddr> = addrs[..9].to_vec();
        for (key, was) in before.iter().enumerate() {
            if *was != addrs[9] {
                assert_eq!(pick(&fewer, key as u32), *was, "key {key} had no reason to move");
            }
        }
    }

    #[test]
    fn host_names_lose_their_port_and_trailing_dot() {
        for (host, name) in
            [("a.example", "a.example"), ("a.example:80", "a.example"), ("[::1]:8080", "[::1]"), ("[::1]", "[::1]"), ("", "")]
        {
            assert_eq!(host_name(host), name);
        }
        let plan = crate::static_plan("a.example", "/", vec!["127.0.0.1:1".parse().unwrap()], 443);
        for host in ["a.example.", "A.example.:80"] {
            assert!(match_request(&plan, host, "/").is_some(), "{host}");
        }
        assert_eq!(https_location(&plan, "[::1]:8080", "/x"), "https://[::1]/x");
    }

    #[test]
    fn rewrite_substitutes_captures() {
        assert_eq!(apply_rewrite("/$2", &["all".into(), "a".into(), "b".into()], ""), "/b");
        assert_eq!(apply_rewrite("/app", &[], ""), "/app");
    }

    #[test]
    fn rewrite_encodes_what_the_client_sent() {
        let caps = |c: &str| ["".to_string(), c.to_string()];
        assert_eq!(apply_rewrite("/$1", &caps("a b?c\u{e9}%"), "q=1"), "/a%20b%3Fc%C3%A9%25?q=1");
        assert_eq!(apply_rewrite("/$1", &caps("a HTTP/1.1\r\nX-Evil: 1"), ""), "/a%20HTTP/1.1%0D%0AX-Evil:%201");
        assert_eq!(apply_rewrite("/s?id=$1", &caps("a&b=c"), "q=1"), "/s?id=a%26b=c&q=1", "a capture cannot add arguments");
        assert_eq!(apply_rewrite("/s?", &[], "q=1"), "/s");
        assert_eq!(apply_rewrite("$1", &caps("/x"), ""), "/x");
        assert_eq!(apply_rewrite("$1", &caps("x"), ""), "/x");
        assert_eq!(apply_rewrite("/a%20b", &[], ""), "/a%20b", "the author's own encoding is kept");
    }

    #[test]
    fn redirects_never_carry_decoded_bytes() {
        let mut redir = RequestRedirect { scheme: None, hostname: None, path: None, port: None, status: 302 };
        assert_eq!(redirect_location(&redir, "a", "/x%0d%0aY:%20z", "", "/").1, "http://a/x%0d%0aY:%20z");
        redir.path = Some(RedirectPath::Prefix("/new".into()));
        assert_eq!(redirect_location(&redir, "a", "/old/x%0d%0aY:%20z", "", "/old").1, "http://a/new/x%0D%0AY:%20z");
    }

    #[test]
    fn least_conn_counts_requests_and_shares_ties() {
        let addrs: Vec<SocketAddr> = (1..=3).map(|p| SocketAddr::from(([127, 0, 0, 1], p))).collect();
        let set = BackendSet::new("b", addrs.clone(), LbPolicy::LeastConn, Protocol::Http);
        let mut held: Vec<_> = (0..9)
            .map(|_| {
                let i = set.select(None, &[], None).unwrap();
                (i, set.track(i))
            })
            .collect();
        for i in 0..3 {
            assert_eq!(held.iter().filter(|(at, _)| *at == i).count(), 3);
        }
        held.retain(|(at, _)| *at != 1);
        assert_eq!(set.select(None, &[], None), Some(1), "the idle endpoint is next");
        drop(held);
        assert!(set.endpoints.iter().all(|ep| ep.inflight.load(Ordering::Relaxed) == 0));
        assert!(BackendSet::new("b", addrs, LbPolicy::RoundRobin, Protocol::Http).track(0).is_none());
    }

    #[test]
    fn a_slot_is_released_where_it_was_taken() {
        let state = Arc::new(LimitState::from_limits(Limits { connections: Some(1), ..Limits::default() }));
        let slot = state.acquire(ip(1)).unwrap();
        assert!(state.acquire(ip(1)).is_none());
        drop(slot);
        assert!(state.acquire(ip(1)).is_some());
        assert_eq!(state.connections.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn bcrypt_is_slow_once_per_login() {
        let auth = BasicAuth::from_htpasswd(&format!("u:{}", bcrypt::hash("right", 4).unwrap()));
        let (right, wrong) = (basic("u", "right"), basic("u", "wrong"));
        assert_eq!(auth.check_quick(Some(&right)), None);
        assert!(auth.check(Some(&right)));
        assert_eq!(auth.check_quick(Some(&right)), Some(true));
        assert!(!auth.check(Some(&wrong)));
        assert_eq!(auth.check_quick(Some(&wrong)), None, "a wrong password is never remembered");
        assert_eq!(auth.check_quick(Some(&basic("nobody", "right"))), Some(false));
        let changed = BasicAuth::from_htpasswd(&format!("u:{}", bcrypt::hash("other", 4).unwrap()));
        assert_eq!(changed.check_quick(Some(&right)), None, "a changed hash forgets the old login");
    }

    #[test]
    fn round_robin_skips_a_down_endpoint() {
        let addr1: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let set = BackendSet::new("b", vec![addr1, addr2], LbPolicy::RoundRobin, Protocol::Http);
        set.note_failure(0);
        let pick = set.select(None, &[], None).unwrap();
        assert_eq!(set.endpoints[pick].addr, addr2);
    }
}
