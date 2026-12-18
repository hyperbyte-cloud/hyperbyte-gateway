use once_cell::sync::Lazy;
use prometheus::{IntCounterVec, Opts};

static REQUESTS: Lazy<IntCounterVec> = Lazy::new(|| {
    let counter = IntCounterVec::new(
        Opts::new(
            "nginx_ingress_controller_requests",
            "Requests served by hyperbyte-gateway, labeled like ingress-nginx",
        ),
        &["ingress", "namespace", "service", "status", "path"],
    )
    .expect("request metric");
    let _ = prometheus::register(Box::new(counter.clone()));
    counter
});

pub fn counter(ingress: &str, namespace: &str, service: &str, status: u16, path: &str) -> prometheus::IntCounter {
    REQUESTS.with_label_values(&[
        if ingress.is_empty() { "-" } else { ingress },
        if namespace.is_empty() { "-" } else { namespace },
        if service.is_empty() { "-" } else { service },
        &status.to_string(),
        if path.is_empty() { "-" } else { path },
    ])
}

pub fn record(ingress: &str, namespace: &str, service: &str, status: u16, path: &str) {
    counter(ingress, namespace, service, status, path).inc();
}

pub fn encode() -> String {
    let families = prometheus::gather();
    let encoder = prometheus::TextEncoder::new();
    let mut buf = String::new();
    if encoder.encode_utf8(&families, &mut buf).is_err() {
        return String::new();
    }
    buf
}
