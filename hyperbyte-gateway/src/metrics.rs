//! Prometheus metrics, cheap enough to record on every request.
//!
//! Worker threads never share a counter: each writes to its own shard and a scrape adds
//! the shards up, because one atomic shared by a dozen busy threads costs more than the
//! rest of the accounting. Metrics that ingress-nginx also has keep its names and labels;
//! the others start with `hyperbyte_gateway_`.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::plan::Plan;

/// More threads than this share shards, which is slower but still correct.
const SHARDS: usize = 16;

fn shard() -> usize {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    thread_local!(static INDEX: usize = NEXT.fetch_add(1, Relaxed) as usize % SHARDS);
    INDEX.with(|i| *i)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// On its own cache line, so neighbours do not slow each other down.
#[repr(align(64))]
struct Slot(AtomicU64);

/// A process-wide counter.
pub struct Counter([Slot; SHARDS]);

impl Counter {
    const fn new() -> Self {
        Counter([const { Slot(AtomicU64::new(0)) }; SHARDS])
    }

    pub fn inc(&self) {
        self.0[shard()].0.fetch_add(1, Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.iter().map(|slot| slot.0.load(Relaxed)).sum()
    }
}

/// Upper bounds in microseconds: ingress-nginx's buckets, and three below them because
/// most in-cluster requests take under 5 ms.
const BUCKETS_US: [u64; 14] =
    [500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000];

#[derive(Default)]
struct Histogram {
    /// One per bound, then everything slower.
    buckets: [AtomicU64; BUCKETS_US.len() + 1],
    sum_us: AtomicU64,
}

impl Histogram {
    fn observe(&self, took: Duration) {
        let us = took.as_micros().min(u128::from(u64::MAX)) as u64;
        self.buckets[BUCKETS_US.partition_point(|bound| *bound < us)].fetch_add(1, Relaxed);
        self.sum_us.fetch_add(us, Relaxed);
    }
}

/// Statuses with a counter of their own; the rest go through a lock.
const STATUSES: [u16; 26] =
    [101, 200, 201, 202, 204, 206, 301, 302, 303, 304, 307, 308, 400, 401, 403, 404, 405, 409, 413, 422, 429, 499, 500, 502, 503, 504];

#[derive(Default)]
#[repr(align(64))]
struct RouteShard {
    statuses: [AtomicU64; STATUSES.len()],
    request: Histogram,
    header: Histogram,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Labels {
    ingress: String,
    namespace: String,
    service: String,
    path: String,
}

/// How a request ended.
#[derive(Clone, Copy, Debug)]
pub struct Outcome {
    /// What the client was sent; 499 if it left before that, as nginx logs it.
    pub status: u16,
    /// From the first byte of the request to the last byte of the response.
    pub took: Duration,
    /// From choosing a backend to its response head.
    pub header_took: Option<Duration>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Counters of one route, kept while a plan uses it.
pub struct RouteMetrics {
    labels: Labels,
    shards: [OnceLock<Box<RouteShard>>; SHARDS],
    other_statuses: Mutex<BTreeMap<u16, u64>>,
}

impl RouteMetrics {
    fn new(labels: Labels) -> Self {
        Self { labels, shards: Default::default(), other_statuses: Mutex::default() }
    }

    fn mine(&self) -> &RouteShard {
        self.shards[shard()].get_or_init(Box::default)
    }

    fn all(&self) -> impl Iterator<Item = &RouteShard> {
        self.shards.iter().filter_map(|s| s.get().map(|b| &**b))
    }

    fn sum(&self, field: impl Fn(&RouteShard) -> &AtomicU64) -> u64 {
        self.all().map(|s| field(s).load(Relaxed)).sum()
    }

    /// Count an answer the gateway gave by itself: a redirect, a refusal, an error.
    pub fn count(&self, status: u16) {
        match STATUSES.iter().position(|s| *s == status) {
            Some(at) => {
                self.mine().statuses[at].fetch_add(1, Relaxed);
            }
            None => *lock(&self.other_statuses).entry(status).or_default() += 1,
        }
    }

    /// Record a request that went to a backend.
    pub fn record(&self, outcome: Outcome) {
        self.count(outcome.status);
        let mine = self.mine();
        // An upgraded connection lasts as long as its user stays: not a response time.
        if outcome.status != 101 {
            mine.request.observe(outcome.took);
        }
        if let Some(took) = outcome.header_took {
            mine.header.observe(took);
        }
        mine.bytes_in.fetch_add(outcome.bytes_in, Relaxed);
        mine.bytes_out.fetch_add(outcome.bytes_out, Relaxed);
    }

    fn by_status(&self) -> BTreeMap<u16, u64> {
        let mut out = lock(&self.other_statuses).clone();
        for (at, status) in STATUSES.iter().enumerate() {
            let n = self.sum(|s| &s.statuses[at]);
            if n > 0 {
                out.insert(*status, n);
            }
        }
        out
    }
}

fn routes() -> &'static Mutex<BTreeMap<Labels, Arc<RouteMetrics>>> {
    static ROUTES: OnceLock<Mutex<BTreeMap<Labels, Arc<RouteMetrics>>>> = OnceLock::new();
    ROUTES.get_or_init(Default::default)
}

/// The counters for a route. The same labels give the same counters, so they carry on when
/// the configuration is compiled again.
pub fn route(ingress: &str, namespace: &str, service: &str, path: &str) -> Arc<RouteMetrics> {
    let or_dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
    let labels = Labels { ingress: or_dash(ingress), namespace: or_dash(namespace), service: or_dash(service), path: or_dash(path) };
    let mut routes = lock(routes());
    Arc::clone(routes.entry(labels.clone()).or_insert_with(|| Arc::new(RouteMetrics::new(labels))))
}

/// Requests that matched no route: unknown hosts and paths, and malformed requests.
pub fn unmatched() -> &'static Arc<RouteMetrics> {
    static UNMATCHED: OnceLock<Arc<RouteMetrics>> = OnceLock::new();
    UNMATCHED.get_or_init(|| route("", "", "", ""))
}

/// One HTTP/1 worker. Only that worker writes.
#[derive(Default)]
pub struct WorkerStats {
    tls: bool,
    pub accepted: AtomicU64,
    /// Refreshed on every pass of the event loop.
    pub clients: AtomicU64,
    pub upstreams: AtomicU64,
    pub upstreams_idle: AtomicU64,
    pub upstream_new: AtomicU64,
    pub upstream_reused: AtomicU64,
}

fn workers() -> &'static Mutex<Vec<Arc<WorkerStats>>> {
    static WORKERS: OnceLock<Mutex<Vec<Arc<WorkerStats>>>> = OnceLock::new();
    WORKERS.get_or_init(Default::default)
}

pub fn worker(tls: bool) -> Arc<WorkerStats> {
    let stats = Arc::new(WorkerStats { tls, ..WorkerStats::default() });
    lock(workers()).push(Arc::clone(&stats));
    stats
}

pub static H2_ACCEPTED: Counter = Counter::new();
static H2_CLOSED: Counter = Counter::new();

/// An HTTP/2 client connection, counted until dropped.
pub struct H2Connection(());

impl H2Connection {
    pub fn open() -> Self {
        H2_ACCEPTED.inc();
        H2Connection(())
    }
}

impl Drop for H2Connection {
    fn drop(&mut self) {
        H2_CLOSED.inc();
    }
}

/// Open client connections of every kind.
pub fn open_clients() -> u64 {
    let fast: u64 = lock(workers()).iter().map(|w| w.clients.load(Relaxed)).sum();
    let h2_closed = H2_CLOSED.get();
    fast + H2_ACCEPTED.get().saturating_sub(h2_closed)
}

/// Requests Pingora sent on a new or a reused backend connection.
pub static PINGORA_UPSTREAM_NEW: Counter = Counter::new();
pub static PINGORA_UPSTREAM_REUSED: Counter = Counter::new();
/// Attempts that failed before a response: refused, reset or closed; or timed out.
pub static UPSTREAM_ERRORS: Counter = Counter::new();
pub static UPSTREAM_TIMEOUTS: Counter = Counter::new();
/// Requests tried again on another endpoint.
pub static UPSTREAM_RETRIES: Counter = Counter::new();

static RELOADS: Counter = Counter::new();
static RELOAD_ERRORS: Counter = Counter::new();
static LAST_RELOAD: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);
static LEADER: AtomicU64 = AtomicU64::new(0);

/// A configuration is being served, with `rejected` problems found in it.
pub fn config_served(rejected: usize) {
    RELOADS.inc();
    LAST_RELOAD.store(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()), Relaxed);
    REJECTED.store(rejected as u64, Relaxed);
}

/// Reading the cluster or writing to it failed.
pub fn config_failed() {
    RELOAD_ERRORS.inc();
}

pub fn set_leader(leader: bool) {
    LEADER.store(u64::from(leader), Relaxed);
}

/// The text of one scrape, family by family.
struct Text(String);

impl Text {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        self.0.push_str(name);
        for (i, (key, value)) in labels.iter().enumerate() {
            self.0.push(if i == 0 { '{' } else { ',' });
            let _ = write!(self.0, "{key}=\"");
            for c in value.chars() {
                match c {
                    '\\' => self.0.push_str("\\\\"),
                    '"' => self.0.push_str("\\\""),
                    '\n' => self.0.push_str("\\n"),
                    c => self.0.push(c),
                }
            }
            self.0.push('"');
        }
        if !labels.is_empty() {
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }

    fn histogram(&mut self, name: &str, route: &RouteMetrics, pick: impl Fn(&RouteShard) -> &Histogram) {
        let labels = route.labels.pairs();
        let mut total = 0;
        let mut lines = Vec::with_capacity(BUCKETS_US.len() + 1);
        for at in 0..=BUCKETS_US.len() {
            total += route.sum(|s| &pick(s).buckets[at]);
            let bound = BUCKETS_US.get(at).map_or("+Inf".to_string(), |us| (*us as f64 / 1e6).to_string());
            lines.push((bound, total));
        }
        if total == 0 {
            return;
        }
        let bucket = format!("{name}_bucket");
        for (bound, count) in &lines {
            let mut labels = labels.to_vec();
            labels.push(("le", bound));
            self.sample(&bucket, &labels, count);
        }
        self.sample(&format!("{name}_sum"), &labels, route.sum(|s| &pick(s).sum_us) as f64 / 1e6);
        self.sample(&format!("{name}_count"), &labels, total);
    }
}

impl Labels {
    fn pairs(&self) -> [(&'static str, &str); 4] {
        [("ingress", &self.ingress), ("namespace", &self.namespace), ("service", &self.service), ("path", &self.path)]
    }
}

/// Everything, in Prometheus text format.
pub fn encode(plan: &Plan) -> String {
    let mut out = Text(String::with_capacity(16 * 1024));
    encode_routes(&mut out);
    encode_connections(&mut out);
    encode_config(&mut out, plan);
    // CPU, memory and file descriptors of the process, from the prometheus crate.
    let _ = prometheus::TextEncoder::new().encode_utf8(&prometheus::gather(), &mut out.0);
    out.0
}

fn encode_routes(out: &mut Text) {
    unmatched();
    let list: Vec<Arc<RouteMetrics>> = {
        let mut routes = lock(routes());
        let list = routes.values().cloned().collect();
        // Held only by the map and this list: the route is gone. It is reported once more.
        routes.retain(|_, route| Arc::strong_count(route) > 2);
        list
    };
    let name = "nginx_ingress_controller_requests";
    out.family(name, "counter", "Requests answered, by the status the client was sent (499: the client left first).");
    for route in &list {
        for (status, count) in route.by_status() {
            let [ingress, namespace, service, path] = route.labels.pairs();
            out.sample(name, &[ingress, namespace, service, ("status", &status.to_string()), path], count);
        }
    }
    let name = "nginx_ingress_controller_request_duration_seconds";
    out.family(name, "histogram", "Time from the first byte of a proxied request to the last byte of its response.");
    for route in &list {
        out.histogram(name, route, |s| &s.request);
    }
    let name = "nginx_ingress_controller_header_duration_seconds";
    out.family(name, "histogram", "Time a backend took to answer with a response head, connecting and retries included.");
    for route in &list {
        out.histogram(name, route, |s| &s.header);
    }
    type Bytes = fn(&RouteShard) -> &AtomicU64;
    for (name, help, field) in [
        ("hyperbyte_gateway_request_body_bytes_total", "Request body bytes received from clients.", (|s| &s.bytes_in) as Bytes),
        ("hyperbyte_gateway_response_body_bytes_total", "Response body bytes sent to clients.", |s| &s.bytes_out),
    ] {
        out.family(name, "counter", help);
        for route in &list {
            let bytes = route.sum(field);
            if bytes > 0 {
                out.sample(name, &route.labels.pairs(), bytes);
            }
        }
    }
}

fn encode_connections(out: &mut Text) {
    let workers = lock(workers()).clone();
    let sum = |tls: Option<bool>, field: fn(&WorkerStats) -> &AtomicU64| -> u64 {
        workers.iter().filter(|w| tls.is_none_or(|tls| w.tls == tls)).map(|w| field(w).load(Relaxed)).sum()
    };
    // Read "closed" first: a connection that opens and closes in between must not make it negative.
    let h2_closed = H2_CLOSED.get();
    let h2_accepted = H2_ACCEPTED.get();
    let name = "hyperbyte_gateway_client_connections";
    out.family(name, "gauge", "Open client connections.");
    out.sample(name, &[("listener", "http")], sum(Some(false), |w| &w.clients));
    out.sample(name, &[("listener", "https")], sum(Some(true), |w| &w.clients));
    out.sample(name, &[("listener", "h2")], h2_accepted.saturating_sub(h2_closed));
    let name = "hyperbyte_gateway_client_connections_accepted_total";
    out.family(name, "counter", "Client connections accepted. An HTTP/2 connection counts under https and again under h2.");
    out.sample(name, &[("listener", "http")], sum(Some(false), |w| &w.accepted));
    out.sample(name, &[("listener", "https")], sum(Some(true), |w| &w.accepted));
    out.sample(name, &[("listener", "h2")], h2_accepted);
    let name = "hyperbyte_gateway_upstream_connections";
    out.family(name, "gauge", "Backend connections of the HTTP/1 engine.");
    let (open, idle) = (sum(None, |w| &w.upstreams), sum(None, |w| &w.upstreams_idle));
    out.sample(name, &[("state", "active")], open.saturating_sub(idle));
    out.sample(name, &[("state", "idle")], idle);
    let name = "hyperbyte_gateway_upstream_requests_total";
    out.family(name, "counter", "Attempts sent to backends, by whether the connection was new or reused.");
    for (engine, connection, count) in [
        ("http1", "new", sum(None, |w| &w.upstream_new)),
        ("http1", "reused", sum(None, |w| &w.upstream_reused)),
        ("pingora", "new", PINGORA_UPSTREAM_NEW.get()),
        ("pingora", "reused", PINGORA_UPSTREAM_REUSED.get()),
    ] {
        out.sample(name, &[("engine", engine), ("connection", connection)], count);
    }
    let name = "hyperbyte_gateway_upstream_failures_total";
    out.family(name, "counter", "Attempts that failed before a response head arrived.");
    out.sample(name, &[("reason", "error")], UPSTREAM_ERRORS.get());
    out.sample(name, &[("reason", "timeout")], UPSTREAM_TIMEOUTS.get());
    let name = "hyperbyte_gateway_upstream_retries_total";
    out.family(name, "counter", "Requests tried again on another endpoint.");
    out.sample(name, &[], UPSTREAM_RETRIES.get());
}

fn encode_config(out: &mut Text, plan: &Plan) {
    let name = "hyperbyte_gateway_backend_endpoints";
    out.family(name, "gauge", "Endpoints per backend. Ejected ones failed recently and are skipped for 10 seconds.");
    let mut backends: Vec<_> = plan.backends.iter().collect();
    backends.sort_by_key(|(id, _)| *id);
    for (id, handle) in backends {
        let set = handle.set.load();
        let healthy = (0..set.endpoints.len()).filter(|i| set.healthy(*i)).count();
        out.sample(name, &[("backend", id), ("state", "healthy")], healthy);
        out.sample(name, &[("backend", id), ("state", "ejected")], set.endpoints.len() - healthy);
    }
    let name = "nginx_ingress_controller_ssl_expire_time_seconds";
    out.family(name, "gauge", "When the certificate served for a host expires, as a Unix time. Host _ is the default certificate.");
    let mut certs: Vec<_> = plan.certs.iter().map(|(host, cert)| (host.as_str(), cert)).collect();
    certs.extend(plan.default_cert.as_ref().map(|cert| ("_", cert)));
    certs.sort_by_key(|(host, _)| *host);
    for (host, cert) in certs {
        if let Some(at) = expires_at(cert) {
            out.sample(name, &[("host", host)], at);
        }
    }
    for (name, kind, help, value) in [
        (
            "hyperbyte_gateway_config_last_success_timestamp_seconds",
            "gauge",
            "When configuration was last read and served.",
            LAST_RELOAD.load(Relaxed),
        ),
        (
            "hyperbyte_gateway_config_rejected",
            "gauge",
            "Problems in the current configuration: rejected Ingresses, invalid access control, bad patterns.",
            REJECTED.load(Relaxed),
        ),
        ("hyperbyte_gateway_config_hosts", "gauge", "Hosts being served.", plan.hosts.len() as u64),
        ("hyperbyte_gateway_leader", "gauge", "1 on the replica that writes status and provisions Gateways.", LEADER.load(Relaxed)),
    ] {
        out.family(name, kind, help);
        out.sample(name, &[], value);
    }
    let name = "hyperbyte_gateway_config_reloads_total";
    out.family(name, "counter", "Configuration reads. An error is a failed read, or a failed status write after serving it.");
    out.sample(name, &[("result", "success")], RELOADS.get());
    out.sample(name, &[("result", "error")], RELOAD_ERRORS.get());
    let name = "hyperbyte_gateway_build_info";
    out.family(name, "gauge", "The running version.");
    out.sample(name, &[("version", env!("CARGO_PKG_VERSION"))], 1);
}

fn expires_at(cert: &crate::plan::CertifiedKey) -> Option<i64> {
    let epoch = openssl::asn1::Asn1Time::from_unix(0).ok()?;
    let diff = epoch.diff(cert.leaf.not_after()).ok()?;
    Some(i64::from(diff.days) * 86_400 + i64::from(diff.secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(status: u16, ms: u64) -> Outcome {
        let took = Duration::from_millis(ms);
        Outcome { status, took, header_took: Some(took / 2), bytes_in: 10, bytes_out: 100 }
    }

    fn lines(ingress: &str) -> Vec<String> {
        encode(&Plan::empty()).lines().filter(|l| l.contains(&format!("ingress=\"{ingress}\""))).map(str::to_string).collect()
    }

    #[test]
    fn threads_add_up_and_buckets_are_cumulative() {
        let r = route("sum", "ns", "svc", "/");
        let threads: Vec<_> = (0..40)
            .map(|_| {
                let r = Arc::clone(&r);
                std::thread::spawn(move || {
                    r.record(outcome(200, 1));
                    r.record(outcome(502, 30_000));
                    r.count(418);
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        let got = lines("sum");
        let has = |line: &str| assert!(got.iter().any(|l| l == line), "{line}\nin {got:#?}");
        let labels = r#"ingress="sum",namespace="ns",service="svc""#;
        for status in [200, 418, 502] {
            has(&format!(r#"nginx_ingress_controller_requests{{{labels},status="{status}",path="/"}} 40"#));
        }
        let name = "nginx_ingress_controller_request_duration_seconds";
        has(&format!(r#"{name}_bucket{{{labels},path="/",le="0.0005"}} 0"#));
        has(&format!(r#"{name}_bucket{{{labels},path="/",le="0.001"}} 40"#));
        has(&format!(r#"{name}_bucket{{{labels},path="/",le="10"}} 40"#));
        has(&format!(r#"{name}_bucket{{{labels},path="/",le="+Inf"}} 80"#));
        has(&format!(r#"{name}_count{{{labels},path="/"}} 80"#));
        has(&format!(r#"{name}_sum{{{labels},path="/"}} 1200.04"#));
        has(&format!(r#"hyperbyte_gateway_response_body_bytes_total{{{labels},path="/"}} 8000"#));
    }

    #[test]
    fn a_removed_route_is_forgotten() {
        let r = route("gone", "ns", "svc", "/");
        r.count(200);
        drop(route("gone", "ns", "svc", "/"));
        assert_eq!(lines("gone").len(), 1);
        assert_eq!(lines("gone").len(), 1, "still in use");
        drop(r);
        // Other tests scrape too, and a scrape in progress holds every route for a moment.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !lines("gone").is_empty() {
            assert!(std::time::Instant::now() < deadline);
        }
    }

    #[test]
    fn upgraded_connections_are_not_response_times() {
        let r = route("ws", "ns", "svc", "/");
        r.record(outcome(101, 3_600_000));
        assert!(!lines("ws").iter().any(|l| l.contains("request_duration")), "{:?}", lines("ws"));
        assert!(lines("ws").iter().any(|l| l.contains(r#"status="101""#)));
    }

    #[test]
    fn label_values_are_escaped() {
        let r = route("esc", "ns", "svc", "/a\"b\\c\nd");
        r.count(200);
        assert!(lines("esc")[0].contains(r#"path="/a\"b\\c\nd""#), "{:?}", lines("esc"));
    }

    #[test]
    fn every_family_is_declared_once_and_every_sample_parses() {
        route("fmt", "ns", "svc", "/").record(outcome(200, 1));
        let text = encode(&crate::static_plan("a", "/", vec!["127.0.0.1:1".parse().unwrap()], 443));
        let mut families = std::collections::BTreeSet::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                assert!(families.insert(rest.split(' ').next().unwrap().to_string()), "declared twice: {line}");
            } else if !line.starts_with('#') {
                let (_, value) = line.rsplit_once(' ').unwrap();
                assert!(value.parse::<f64>().is_ok(), "{line}");
            }
        }
        for name in ["process_cpu_seconds_total", "process_resident_memory_bytes", "hyperbyte_gateway_build_info"] {
            assert!(families.contains(name), "{name} missing from {families:?}");
        }
        assert!(text.contains(r#"hyperbyte_gateway_backend_endpoints{backend="static/upstream",state="healthy"} 1"#));
    }
}
