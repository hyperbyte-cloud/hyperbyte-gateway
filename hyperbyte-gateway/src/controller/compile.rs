//! Turn Ingress, Service, EndpointSlice, Secret, and ConfigMap objects into a [`Plan`].

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use k8s_openapi::api::core::v1::{ConfigMap, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use regex::RegexBuilder;

use super::access::{access_of, client_auth_of, denied_anyway, is_url_or_path, with_realm, Access};
use crate::plan::{
    Affinity, BackendHandle, BackendSet, BasicAuth, Canary, CertifiedKey, Cors, Elsewhere, HostClientAuth, HostRoute, LbPolicy, Limits,
    NextUpstream, PathKind, PathRule, Plan, Protocol, RealIp, Template,
};

const SNIPPET_ANNOTATIONS: &[&str] = &[
    "nginx.ingress.kubernetes.io/configuration-snippet",
    "nginx.ingress.kubernetes.io/server-snippet",
    "nginx.ingress.kubernetes.io/auth-snippet",
    "nginx.ingress.kubernetes.io/modsecurity-snippet",
];

#[derive(Clone, Debug)]
pub struct WatchConfig {
    pub class_name: String,
    pub controller_name: String,
    pub watch_without_class: bool,
    pub http_port: u16,
    pub https_port: u16,
    /// Data-plane mode: compile only this Gateway (`namespace/name`) and no Ingress.
    pub only_gateway: Option<String>,
    /// Whether Gateway routes go into this process's plan. A provisioned controller
    /// computes Gateway status but leaves serving to the per-Gateway data planes.
    pub serve_gateways: bool,
}

impl WatchConfig {
    /// Gateways run on their own data planes (provisioned controller or data-plane process).
    pub fn provisioned(&self) -> bool {
        self.only_gateway.is_some() || !self.serve_gateways
    }
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            class_name: "nginx".into(),
            controller_name: "hyperbyte.cloud/ingress".into(),
            watch_without_class: false,
            http_port: 80,
            https_port: 443,
            only_gateway: None,
            serve_gateways: true,
        }
    }
}

#[derive(Clone, Copy)]
pub struct ClusterView<'a> {
    pub ingresses: &'a [Ingress],
    pub services: &'a [Service],
    pub slices: &'a [EndpointSlice],
    pub secrets: &'a [Secret],
    pub config: Option<&'a ConfigMap>,
    pub default_secret: Option<&'a Secret>,
    pub gateway_classes: &'a [crate::controller::gateway::GatewayClass],
    pub gateways: &'a [crate::controller::gateway::Gateway],
    pub http_routes: &'a [crate::controller::gateway::HTTPRoute],
    pub grants: &'a [crate::controller::gateway::ReferenceGrant],
    pub namespaces: &'a [k8s_openapi::api::core::v1::Namespace],
}

/// A [`ClusterView`] whose objects are found by name, not by looking through all of them for
/// every path of every Ingress. Of two with one name, the first counts.
pub(crate) struct Indexed<'a> {
    view: ClusterView<'a>,
    names: Rc<Names<'a>>,
}

/// Namespace and name.
type Key<'a> = (&'a str, &'a str);

struct Names<'a> {
    services: HashMap<Key<'a>, &'a Service>,
    secrets: HashMap<Key<'a>, &'a Secret>,
    /// By the name of their Service.
    slices: HashMap<Key<'a>, Vec<&'a EndpointSlice>>,
}

fn by_name<'a, T: kube::Resource>(items: &'a [T]) -> HashMap<Key<'a>, &'a T> {
    let mut out = HashMap::with_capacity(items.len());
    for item in items {
        if let (Some(namespace), Some(name)) = (item.meta().namespace.as_deref(), item.meta().name.as_deref()) {
            out.entry((namespace, name)).or_insert(item);
        }
    }
    out
}

impl<'a> Indexed<'a> {
    pub(crate) fn new(view: &ClusterView<'a>) -> Self {
        let mut slices: HashMap<Key<'a>, Vec<&'a EndpointSlice>> = HashMap::new();
        for slice in view.slices {
            let service = slice.metadata.labels.as_ref().and_then(|l| l.get("kubernetes.io/service-name"));
            if let (Some(namespace), Some(service)) = (slice.metadata.namespace.as_deref(), service) {
                slices.entry((namespace, service)).or_default().push(slice);
            }
        }
        let names = Names { services: by_name(view.services), secrets: by_name(view.secrets), slices };
        Self { view: *view, names: Rc::new(names) }
    }

    fn with_gateways(&self, gateways: &'a [crate::controller::gateway::Gateway]) -> Self {
        Self { view: ClusterView { gateways, ..self.view }, names: Rc::clone(&self.names) }
    }

    fn service(&self, namespace: &str, name: &str) -> Option<&'a Service> {
        self.names.services.get(&(namespace, name)).copied()
    }

    pub(crate) fn secret(&self, namespace: &str, name: &str) -> Option<&'a Secret> {
        self.names.secrets.get(&(namespace, name)).copied()
    }

    fn slices_of<'s>(&'s self, namespace: &'s str, service: &'s str) -> &'s [&'a EndpointSlice] {
        self.names.slices.get(&(namespace, service)).map_or(&[], Vec::as_slice)
    }
}

impl<'a> std::ops::Deref for Indexed<'a> {
    type Target = ClusterView<'a>;
    fn deref(&self) -> &ClusterView<'a> {
        &self.view
    }
}

pub struct CompileOutput {
    pub plan: Plan,
    pub rejected: Vec<String>,
    pub gateway: crate::controller::gateway::GatewayReport,
}

pub fn compile(cfg: &WatchConfig, view: &ClusterView<'_>) -> CompileOutput {
    let mut rejected = Vec::new();
    let mut plan = Plan::empty();
    plan.https_port = cfg.https_port;
    apply_configmap(&mut plan, view.config, &mut rejected);
    // Dropping them is ingress-nginx's rule; the Gateway API has none.
    plan.underscores_in_headers |= cfg.only_gateway.is_some();

    let view = &Indexed::new(view);
    let mut selected = Vec::new();
    let ingresses: &[Ingress] = if cfg.only_gateway.is_some() { &[] } else { view.ingresses };
    for ing in ingresses {
        // Another controller's Ingress is its business, whatever it asks for.
        if !ingress_selected(ing, cfg) {
            continue;
        }
        if snippet_present(ing) {
            let name = object_name(&ing.metadata);
            rejected.push(format!("{name}: snippet annotations are rejected (configuration-snippet, server-snippet)"));
            log::error!("rejecting ingress {name}: snippet annotations inject raw nginx and are not supported");
            continue;
        }
        selected.push(ing);
    }
    // ingress-nginx order: oldest first, then namespace/name. The first rule wins a tie.
    selected.sort_by(|a, b| {
        let created = |ing: &Ingress| ing.metadata.creation_timestamp.as_ref().map(|t| t.0);
        created(a).cmp(&created(b)).then_with(|| object_name(&a.metadata).cmp(&object_name(&b.metadata)))
    });

    let mut canaries: Vec<&Ingress> = Vec::new();
    let mut primaries: Vec<&Ingress> = Vec::new();
    for ing in selected {
        if annotation(ing, "nginx.ingress.kubernetes.io/canary").is_some_and(|v| truthy(&v)) {
            canaries.push(ing);
        } else {
            primaries.push(ing);
        }
    }

    let mut defaults = Vec::new();
    let mut host_certs = HostCerts::default();
    let mut hosts = HashMap::new();
    let mut names = OtherNames::default();
    for ing in primaries {
        let rules = ing.spec.as_ref().and_then(|spec| spec.rules.as_deref()).unwrap_or(&[]);
        let named = || rules.iter().map(|rule| rule.host.as_deref().unwrap_or("").to_ascii_lowercase());
        if let Some(aliases) = annotation(ing, "nginx.ingress.kubernetes.io/server-alias").filter(|v| !v.trim().is_empty()) {
            names.aliases.extend(named().map(|host| (host, aliases.clone())));
        }
        if annotation(ing, "nginx.ingress.kubernetes.io/from-to-www-redirect").is_some_and(|v| truthy(&v)) {
            names.www.extend(named());
        }
        push_ingress(&mut plan, view, ing, &mut hosts, &mut defaults, &mut host_certs, &mut rejected);
    }
    host_certs.install(&mut plan, &mut rejected);
    attach_canaries(&mut plan, view, &hosts, &canaries);
    // A default backend is a `/` rule that loses to every path an Ingress spells out: the
    // first rule wins a tie, so these go last. Being a rule, it carries its Ingress's
    // annotations, access control included.
    for (host, rule) in defaults {
        if let Some(at) = hosts.get(&host) {
            plan.hosts[*at].paths.push(rule);
        }
    }
    plan.hosts.iter_mut().for_each(enforce_regex);
    let only: Vec<crate::controller::gateway::Gateway> = match &cfg.only_gateway {
        Some(id) => view
            .gateways
            .iter()
            .filter(|gw| format!("{}/{}", gw.metadata.namespace.as_deref().unwrap_or(""), gw.metadata.name.as_deref().unwrap_or("")) == *id)
            .cloned()
            .collect(),
        None => Vec::new(),
    };
    let gw_view = view.with_gateways(if cfg.only_gateway.is_some() { &only } else { view.gateways });
    let gateway = if cfg.serve_gateways {
        crate::controller::gateway::merge(&mut plan, cfg, &gw_view)
    } else {
        // Status for every Gateway; their routes are served by their own data planes.
        crate::controller::gateway::merge(&mut Plan::empty(), cfg, &gw_view)
    };
    index_hosts(&mut plan);
    names.install(&mut plan, &mut rejected);
    plan.asks_for_certificates = plan.hosts.iter().any(|host| matches!(host.client_auth, Some(HostClientAuth::Asked(_))));

    if let Some(secret) = view.default_secret {
        if let Some(cert) = secret_cert(secret) {
            plan.default_cert = Some(cert);
        }
    }
    if cfg.only_gateway.is_none() && plan.default_cert.is_none() {
        plan.default_cert = placeholder_cert();
    }
    forget_unused_certs();
    CompileOutput { plan, rejected, gateway }
}

/// What clients get for a host without a certificate of its own, when no default one is
/// configured. A certificate they can click past, and health checks can ignore, beats a
/// failed handshake.
fn placeholder_cert() -> Option<Arc<CertifiedKey>> {
    static CERT: std::sync::OnceLock<Option<Arc<CertifiedKey>>> = std::sync::OnceLock::new();
    let make = || -> anyhow::Result<CertifiedKey> {
        let (cert, key) = crate::controller::ca::Ca::generate()?.issue_server(&["placeholder.hyperbyte-gateway.invalid".into()])?;
        CertifiedKey::from_pem(&cert, &key).map_err(|e| anyhow::anyhow!(e))
    };
    CERT.get_or_init(|| make().map(Arc::new).inspect_err(|err| log::error!("placeholder certificate: {err:#}")).ok()).clone()
}

fn apply_configmap(plan: &mut Plan, config: Option<&ConfigMap>, rejected: &mut Vec<String>) {
    let Some(data) = config.and_then(|c| c.data.as_ref()) else {
        return;
    };
    for key in ["http-snippet", "server-snippet", "location-snippet"] {
        if data.contains_key(key) {
            let msg = format!("configmap key {key} is rejected");
            log::error!("{msg}");
            rejected.push(msg);
        }
    }
    plan.blocked = super::access::blocked(data, rejected);
    plan.underscores_in_headers = data.get("enable-underscores-in-headers").is_some_and(|v| truthy(v));
    plan.real_ip = real_ip(data, rejected);
    if data.get("hsts").is_some_and(|v| truthy(v)) {
        let on = |key: &str, default: bool| data.get(key).map_or(default, |v| truthy(v));
        let age = data.get("hsts-max-age").and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(31_536_000);
        let mut value = format!("max-age={age}");
        if on("hsts-include-subdomains", true) {
            value.push_str("; includeSubDomains");
        }
        if on("hsts-preload", false) {
            value.push_str("; preload");
        }
        plan.hsts = Some(value);
    }
    if let Some(v) = data.get("ssl-redirect") {
        plan.ssl_redirect = truthy(v);
    }
    if let Some(code) = data.get("http-redirect-code").and_then(|v| v.trim().parse().ok()) {
        // Others mean the default, as on ingress-nginx.
        plan.redirect_code = if [301, 302, 307, 308].contains(&code) { code } else { 308 };
    }
    if let Some(v) = data.get("proxy-connect-timeout") {
        if let Some(d) = parse_seconds(v) {
            plan.connect_timeout = d;
        }
    }
    if let Some(v) = data.get("proxy-read-timeout") {
        if let Some(d) = parse_seconds(v) {
            plan.read_timeout = d;
        }
    }
    if let Some(v) = data.get("proxy-send-timeout") {
        if let Some(d) = parse_seconds(v) {
            plan.send_timeout = d;
        }
    }
    if let Some(n) = data.get("proxy-buffer-size").and_then(|v| parse_size(v)).filter(|n| *n > 0) {
        plan.proxy_buffer_size = n;
    }
    if let Some(v) = data.get("proxy-body-size") {
        if let Some(n) = parse_body_size(v) {
            plan.body_limit = n;
        }
    }
}

fn real_ip(data: &std::collections::BTreeMap<String, String>, rejected: &mut Vec<String>) -> RealIp {
    let on = |key: &str| data.get(key).is_some_and(|v| truthy(v));
    let mut real = RealIp {
        forwarded_headers: on("use-forwarded-headers"),
        real_ip: on("enable-real-ip"),
        proxy_protocol: on("use-proxy-protocol"),
        compute_full: on("compute-full-forwarded-for"),
        request_ids: data.get("generate-request-id").is_none_or(|v| truthy(v)),
        ..RealIp::default()
    };
    if let Some(name) = data.get("forwarded-for-header").map(|v| v.trim()).filter(|v| !v.is_empty()) {
        real.header = name.to_string();
    }
    if let Some(list) = data.get("proxy-real-ip-cidr").filter(|v| !v.trim().is_empty()) {
        // One that cannot be read is left out: trusting too few is the safe mistake.
        real.trusted = list
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .filter_map(|part| {
                let net = net_or_address(part);
                if net.is_none() {
                    rejected.push(format!("configmap key proxy-real-ip-cidr: {part:?} is not an address or CIDR, and is not trusted"));
                }
                net
            })
            .collect();
    }
    real
}

/// `10.0.0.0/8` or `10.0.0.1`.
pub(super) fn net_or_address(text: &str) -> Option<ipnet::IpNet> {
    text.parse().ok().or_else(|| text.parse::<std::net::IpAddr>().ok().map(ipnet::IpNet::from))
}

/// The route for `host`, created if this is its first Ingress: every Ingress for one host
/// shares one server, as in ingress-nginx.
fn ingress_host<'a>(plan: &'a mut Plan, hosts: &mut Hosts, host: &str) -> &'a mut HostRoute {
    let at = *hosts.entry(host.into()).or_insert_with(|| {
        plan.hosts.push(HostRoute {
            name: host.into(),
            gateway: String::new(),
            tls: false,
            multi_label: false,
            client_auth: None,
            paths: Vec::new(),
        });
        plan.hosts.len() - 1
    });
    &mut plan.hosts[at]
}

/// Where in the plan the hosts of the Ingresses are.
type Hosts = HashMap<String, usize>;

/// As ingress-nginx: one pattern on a host makes every path of the host a pattern, so all
/// of them are tried longest first. Otherwise `/(.*)` would beat a plain `/api/v1`.
fn enforce_regex(host: &mut HostRoute) {
    if !host.gateway.is_empty() || !host.paths.iter().any(|rule| matches!(rule.kind, PathKind::Regex(_))) {
        return;
    }
    for rule in &mut host.paths {
        if let PathKind::Prefix(path) | PathKind::Exact(path) = &rule.kind {
            if let Ok(re) = path_regex(path) {
                rule.kind = PathKind::Regex(re);
            }
        }
    }
}

/// `location ~* "^/path"`: from the start of the path, ignoring case.
fn path_regex(path: &str) -> Result<regex::Regex, regex::Error> {
    RegexBuilder::new(&format!("^(?:{path})")).case_insensitive(true).build()
}

fn push_ingress(
    plan: &mut Plan,
    view: &Indexed<'_>,
    ing: &Ingress,
    hosts: &mut Hosts,
    defaults: &mut Vec<(String, PathRule)>,
    host_certs: &mut HostCerts,
    rejected: &mut Vec<String>,
) {
    let ingress_name = ing.metadata.name.clone().unwrap_or_default();
    let namespace = ing.metadata.namespace.clone().unwrap_or_default();
    let spec = match ing.spec.as_ref() {
        Some(spec) => spec,
        None => return,
    };
    let certs = listed_certs(view, &namespace, spec);

    let mut access = access_of(view, ing, rejected);
    match elsewhere_of(ing, view.config) {
        Ok(elsewhere) => access.elsewhere = elsewhere,
        Err(why) => {
            rejected.push(format!("{}: redirect: {why}; answering 503", object_name(&ing.metadata)));
            access.denied = true;
        }
    }
    let client_auth = client_auth_of(view, ing, rejected);
    let default_rule = spec.default_backend.as_ref().map(|backend| {
        let id = ensure_backend(plan, view, &namespace, backend, ing);
        finish_rule(ing, &namespace, &ingress_name, "/", PathKind::Prefix("/".into()), id, &access)
    });
    let rules = spec.rules.as_deref().unwrap_or(&[]);
    let claim = |host: &str, cert: &Arc<CertifiedKey>, has_rule| CertClaim {
        host: host.to_string(),
        namespace: namespace.clone(),
        ingress: ingress_name.clone(),
        cert: Arc::clone(cert),
        has_rule,
    };
    for (hosts, cert) in &certs {
        host_certs.claims.extend(hosts.iter().map(|host| claim(host, cert, false)));
    }
    if rules.is_empty() {
        if let Some(rule) = default_rule {
            ingress_host(plan, hosts, "").asks(client_auth.as_ref());
            defaults.push((String::new(), rule));
        }
        return;
    }
    for rule in rules {
        let host = rule.host.clone().unwrap_or_default().to_ascii_lowercase();
        let mut paths = Vec::new();
        if let Some(http) = rule.http.as_ref() {
            for path in http.paths.iter() {
                let path_str = path.path.clone().unwrap_or_else(|| "/".into());
                let path_type = if path.path_type.is_empty() { "Prefix" } else { path.path_type.as_str() };
                let id = ensure_backend(plan, view, &namespace, &path.backend, ing);
                paths.push(build_path_rule(ing, &namespace, &ingress_name, &path_str, path_type, id, &access, rejected));
            }
        }
        if let Some(cert) = cert_for_rule(&host, &certs).filter(|_| !host.is_empty()) {
            host_certs.claims.push(claim(&host, &cert, true));
        }
        host_certs.owners.entry(host.clone()).or_insert_with(|| namespace.clone());
        // Every host of an Ingress with a tls section is served over HTTPS and redirected to
        // it, with the default certificate if nothing better is found.
        let tls = spec.tls.as_ref().is_some_and(|tls| !tls.is_empty());
        let route = ingress_host(plan, hosts, &host);
        route.paths.extend(paths);
        route.tls |= tls;
        route.asks(client_auth.as_ref());
        if let Some(rule) = &default_rule {
            defaults.push((host, rule.clone()));
        }
    }
}

/// `temporal-redirect`, else `permanent-redirect`. An error when it cannot be followed: the
/// client is not to get something else instead.
fn elsewhere_of(ing: &Ingress, config: Option<&ConfigMap>) -> Result<Option<Elsewhere>, String> {
    let relative = annotation(ing, "nginx.ingress.kubernetes.io/relative-redirects")
        .or_else(|| config?.data.as_ref()?.get("relative-redirects").cloned())
        .is_some_and(|v| truthy(&v));
    let read = |to: Option<String>, code: Option<String>, usual: u16| {
        // As ingress-nginx: what is neither a URL nor a path is no redirect.
        let to = to.map(|to| to.trim().to_string()).filter(|to| is_url_or_path(to))?;
        let code = code.and_then(|code| code.trim().parse().ok()).filter(|code| (300..=308).contains(code));
        Some(Elsewhere::new(code.unwrap_or(usual), &to, relative))
    };
    let temporal = read(
        annotation(ing, "nginx.ingress.kubernetes.io/temporal-redirect"),
        annotation(ing, "nginx.ingress.kubernetes.io/temporal-redirect-code"),
        302,
    );
    let permanent = || {
        read(
            annotation(ing, "nginx.ingress.kubernetes.io/permanent-redirect"),
            annotation(ing, "nginx.ingress.kubernetes.io/permanent-redirect-code"),
            301,
        )
    };
    temporal.or_else(permanent).transpose()
}

/// Other names for hosts: `server-alias`, and with or without `www.`.
#[derive(Default)]
struct OtherNames {
    /// The host, and the aliases as they are written. Oldest Ingress first.
    aliases: Vec<(String, String)>,
    www: Vec<String>,
}

impl OtherNames {
    /// After [`index_hosts`]: a host of an Ingress always comes before an alias.
    fn install(self, plan: &mut Plan, rejected: &mut Vec<String>) {
        let mut done = HashSet::new();
        for (host, aliases) in self.aliases {
            // As on ingress-nginx, the first Ingress with aliases has the say for its host.
            let Some(idx) = plan.exact_hosts.get(&host).and_then(|at| at.first().copied()).filter(|_| done.insert(host.clone())) else {
                continue;
            };
            let cert = plan.certs.get(&host).cloned();
            for alias in aliases.split(',').map(|alias| alias.trim().to_ascii_lowercase()).filter(|alias| !alias.is_empty()) {
                if let Some(pattern) = alias_pattern(&alias) {
                    match pattern {
                        Ok(pattern) => plan.host_patterns.push((pattern, idx)),
                        Err(err) => rejected.push(format!("server-alias {alias} of host {host}: {err}")),
                    }
                    continue;
                }
                if let Some(suffix) = alias.strip_prefix("*.") {
                    if !plan.wildcards.iter().any(|(known, ..)| known == suffix) {
                        plan.wildcards.push((suffix.to_string(), idx, true));
                    }
                } else if !plan.exact_hosts.contains_key(&alias) {
                    plan.exact_hosts.insert(alias.clone(), vec![idx]);
                } else {
                    continue;
                }
                if let Some(cert) = &cert {
                    plan.certs.entry(alias).or_insert_with(|| Arc::clone(cert));
                }
            }
        }
        plan.wildcards.sort_by_key(|w| std::cmp::Reverse(w.0.len()));
        for to in self.www.into_iter().filter(|host| !host.is_empty() && !host.starts_with('*')) {
            let from = to.strip_prefix("www.").map_or_else(|| format!("www.{to}"), str::to_string);
            if plan.exact_hosts.contains_key(&from) {
                continue;
            }
            if let Some(cert) = plan.certs.get(&to).filter(|cert| cert.covers(&from)).cloned() {
                plan.certs.entry(from.clone()).or_insert(cert);
            }
            plan.www.insert(from, to);
        }
    }
}

/// `~^v\d+\.example$`, or nginx's `shop.*`; `None` for a name and for `*.example`.
fn alias_pattern(alias: &str) -> Option<Result<regex::Regex, regex::Error>> {
    if let Some(pattern) = alias.strip_prefix('~') {
        return Some(regex::Regex::new(pattern));
    }
    let start = alias.strip_suffix(".*")?;
    Some(regex::Regex::new(&format!("^{}\\..+$", regex::escape(start))))
}

fn build_path_rule(
    ing: &Ingress,
    namespace: &str,
    ingress_name: &str,
    path: &str,
    path_type: &str,
    backend: String,
    access: &Access,
    rejected: &mut Vec<String>,
) -> PathRule {
    let use_regex = annotation(ing, "nginx.ingress.kubernetes.io/use-regex").is_some_and(|v| truthy(&v));
    // As in ingress-nginx, a rewrite-target implies use-regex, and either applies to every
    // path type.
    let rewrites = annotation(ing, "nginx.ingress.kubernetes.io/rewrite-target").is_some_and(|target| {
        // A Prefix path other than `/` is two nginx locations, so its target always differs.
        !target.is_empty() && (target != path || path_type == "Prefix" && path != "/")
    });
    let kind = if use_regex || rewrites {
        match path_regex(path) {
            Ok(re) => PathKind::Regex(re),
            Err(err) => {
                rejected.push(format!("{namespace}/{ingress_name} regex {path}: {err}"));
                PathKind::Prefix(path.to_string())
            }
        }
    } else if path_type == "Exact" {
        PathKind::Exact(path.to_string())
    } else {
        PathKind::Prefix(path.to_string())
    };
    finish_rule(ing, namespace, ingress_name, path, kind, backend, access)
}

fn finish_rule(
    ing: &Ingress,
    namespace: &str,
    ingress_name: &str,
    path: &str,
    kind: PathKind,
    backend: String,
    access: &Access,
) -> PathRule {
    let service = service_name(&backend).to_string();
    let (open, plain) = (access.is_open(path), access.stays_plain(path));
    let limits = Limits {
        rps: above_zero(annotation(ing, "nginx.ingress.kubernetes.io/limit-rps")),
        rpm: above_zero(annotation(ing, "nginx.ingress.kubernetes.io/limit-rpm")),
        connections: above_zero(annotation(ing, "nginx.ingress.kubernetes.io/limit-connections")),
        burst_multiplier: above_zero(annotation(ing, "nginx.ingress.kubernetes.io/limit-burst-multiplier")),
    };
    PathRule {
        kind,
        path_label: path.to_string(),
        backend,
        // A target equal to the path changes nothing, not even what follows the path.
        rewrite: annotation(ing, "nginx.ingress.kubernetes.io/rewrite-target").filter(|target| target != path),
        app_root: annotation(ing, "nginx.ingress.kubernetes.io/app-root"),
        force_ssl_redirect: access.force_https && !plain,
        ssl_redirect: if plain { Some(false) } else { annotation(ing, "nginx.ingress.kubernetes.io/ssl-redirect").map(|v| truthy(&v)) },
        connect_timeout: annotation(ing, "nginx.ingress.kubernetes.io/proxy-connect-timeout").and_then(|v| parse_seconds(&v)),
        read_timeout: annotation(ing, "nginx.ingress.kubernetes.io/proxy-read-timeout").and_then(|v| parse_seconds(&v)),
        send_timeout: annotation(ing, "nginx.ingress.kubernetes.io/proxy-send-timeout").and_then(|v| parse_seconds(&v)),
        body_limit: annotation(ing, "nginx.ingress.kubernetes.io/proxy-body-size").and_then(|v| parse_body_size(&v)),
        next_upstream: {
            let mut next =
                annotation(ing, "nginx.ingress.kubernetes.io/proxy-next-upstream").map(|v| NextUpstream::parse(&v)).unwrap_or_default();
            if let Some(tries) =
                annotation(ing, "nginx.ingress.kubernetes.io/proxy-next-upstream-tries").and_then(|v| v.trim().parse::<u32>().ok())
            {
                next.tries = tries;
            }
            next
        },
        proxy_buffer_size: annotation(ing, "nginx.ingress.kubernetes.io/proxy-buffer-size").and_then(|v| parse_size(&v)).filter(|n| *n > 0),
        proxy_ssl_verify: annotation(ing, "nginx.ingress.kubernetes.io/proxy-ssl-verify")
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "on" | "true")),
        canary: None,
        affinity: affinity_of(ing, path),
        cors: cors_of(ing),
        whitelist: access.whitelist.clone(),
        denylist: access.denylist.clone(),
        auth: access.auth.clone().filter(|_| !open),
        external: access.external.clone().filter(|_| !open),
        satisfy_any: access.satisfy_any,
        open,
        elsewhere: access.elsewhere.clone(),
        denied: access.denied,
        headers: Vec::new(),
        request_headers: crate::plan::HeaderMod::default(),
        redirect: None,
        ingress: ingress_name.to_string(),
        namespace: namespace.to_string(),
        metrics: crate::metrics::route(ingress_name, namespace, &service, path),
        service,
        limits: Arc::new(crate::plan::LimitState::from_limits(limits)),
    }
}

/// The Service in a backend id (`namespace/service/port`): the `service` label.
fn service_name(backend: &str) -> &str {
    backend.split('/').nth(1).unwrap_or(backend)
}

fn attach_canaries(plan: &mut Plan, view: &Indexed<'_>, hosts: &Hosts, canaries: &[&Ingress]) {
    for ing in canaries {
        let namespace = ing.metadata.namespace.clone().unwrap_or_default();
        let Some(spec) = ing.spec.as_ref() else {
            continue;
        };
        let weight = annotation(ing, "nginx.ingress.kubernetes.io/canary-weight").and_then(|v| v.parse().ok()).unwrap_or(0u32);
        let header = annotation(ing, "nginx.ingress.kubernetes.io/canary-by-header");
        let header_value = annotation(ing, "nginx.ingress.kubernetes.io/canary-by-header-value");
        let Some(rules) = spec.rules.as_ref() else {
            continue;
        };
        for rule in rules {
            let host = rule.host.clone().unwrap_or_default().to_ascii_lowercase();
            let Some(http) = rule.http.as_ref() else {
                continue;
            };
            for path in &http.paths {
                let path_str = path.path.clone().unwrap_or_else(|| "/".into());
                let id = ensure_backend(plan, view, &namespace, &path.backend, ing);
                if let Some(slot) = find_path_mut(plan, hosts, &host, &path_str) {
                    let name = ing.metadata.name.as_deref().unwrap_or("");
                    let metrics = crate::metrics::route(name, &namespace, service_name(&id), &path_str);
                    slot.canary = Some(Canary { backend: id, metrics, weight, header: header.clone(), header_value: header_value.clone() });
                }
            }
        }
    }
}

fn find_path_mut<'a>(plan: &'a mut Plan, hosts: &Hosts, host: &str, path: &str) -> Option<&'a mut PathRule> {
    let route = plan.hosts.get_mut(*hosts.get(host)?)?;
    route.paths.iter_mut().find(|p| p.path_label == path)
}

fn ensure_backend(
    plan: &mut Plan,
    view: &Indexed<'_>,
    namespace: &str,
    backend: &k8s_openapi::api::networking::v1::IngressBackend,
    ing: &Ingress,
) -> String {
    let Some(svc) = backend.service.as_ref() else {
        return format!("{namespace}/unknown");
    };
    let port_label = svc
        .port
        .as_ref()
        .map(|p| match (&p.number, &p.name) {
            (Some(n), _) => n.to_string(),
            (_, Some(name)) => name.clone(),
            _ => "80".into(),
        })
        .unwrap_or_else(|| "80".into());
    // Ingresses may reach one Service port in different ways, so how is part of the id.
    let protocol =
        annotation(ing, "nginx.ingress.kubernetes.io/backend-protocol").and_then(|v| Protocol::parse(&v)).unwrap_or(Protocol::Http);
    let policy = lb_policy(ing);
    let mut id = format!("{namespace}/{}/{}", svc.name, port_label);
    if protocol != Protocol::Http {
        id.push_str(&format!("/{protocol:?}").to_ascii_lowercase());
    }
    match &policy {
        LbPolicy::RoundRobin => {}
        LbPolicy::LeastConn => id.push_str("/least_conn"),
        LbPolicy::Hash(_) => {
            id.push_str("/hash ");
            id.push_str(annotation(ing, "nginx.ingress.kubernetes.io/upstream-hash-by").unwrap_or_default().trim());
        }
    }
    if plan.backends.contains_key(&id) {
        return id;
    }
    let addrs = resolve_endpoints(view, namespace, &svc.name, svc.port.as_ref());
    let set = BackendSet::new(id.clone(), addrs, policy, protocol);
    plan.backends.insert(id.clone(), BackendHandle::new(set));
    id
}

fn lb_policy(ing: &Ingress) -> LbPolicy {
    if let Some(expr) = annotation(ing, "nginx.ingress.kubernetes.io/upstream-hash-by") {
        if let Ok(key) = Template::parse(&expr) {
            return LbPolicy::Hash(key);
        }
    }
    if annotation(ing, "nginx.ingress.kubernetes.io/load-balance").is_some_and(|v| v == "least_conn") {
        return LbPolicy::LeastConn;
    }
    LbPolicy::RoundRobin
}

pub(crate) fn service_endpoints(view: &Indexed<'_>, namespace: &str, service: &str, port: Option<i32>) -> Vec<SocketAddr> {
    let backend = port.map(|number| k8s_openapi::api::networking::v1::ServiceBackendPort { name: None, number: Some(number) });
    resolve_endpoints(view, namespace, service, backend.as_ref())
}

pub(crate) fn service_has_port(view: &Indexed<'_>, namespace: &str, service: &str, port: Option<i32>) -> bool {
    let Some(port) = port else {
        return false;
    };
    let Some(svc) = view.service(namespace, service) else {
        return false;
    };
    svc.spec.as_ref().and_then(|spec| spec.ports.as_ref()).is_some_and(|ports| ports.iter().any(|item| item.port == port))
}

fn resolve_endpoints(
    view: &Indexed<'_>,
    namespace: &str,
    service: &str,
    port: Option<&k8s_openapi::api::networking::v1::ServiceBackendPort>,
) -> Vec<SocketAddr> {
    let svc = view.service(namespace, service);
    let Some(wanted) = service_port(svc, port) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for slice in view.slices_of(namespace, service) {
        let ports = slice.ports.as_deref().unwrap_or(&[]);
        let Some(number) = wanted.in_slice(ports) else { continue };
        for ep in slice.endpoints.as_deref().unwrap_or(&[]) {
            let ready = ep.conditions.as_ref().and_then(|c| c.ready).unwrap_or(true);
            if !ready {
                continue;
            }
            for addr in ep.addresses.iter() {
                if let Ok(ip) = addr.parse() {
                    out.push(SocketAddr::new(ip, number as u16));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// How to find a Service port in an EndpointSlice.
struct WantedPort {
    /// The Service port's name. Slices carry it too, as an empty string when it has none.
    name: Option<String>,
    /// The pod's port, when the Service gives a number.
    number: Option<i32>,
}

impl WantedPort {
    fn in_slice(&self, ports: &[k8s_openapi::api::discovery::v1::EndpointPort]) -> Option<i32> {
        let by_name = self.name.as_ref().and_then(|name| ports.iter().find(|p| p.name.as_deref().unwrap_or("") == name));
        let by_number = || self.number.and_then(|number| ports.iter().find(|p| p.port == Some(number)));
        // Slices written by hand may name ports as they like; one port leaves no doubt.
        let only = || ports.first().filter(|_| ports.len() == 1);
        by_name.or_else(by_number).or_else(only).and_then(|p| p.port).or(self.number.filter(|_| ports.is_empty()))
    }
}

fn service_port(svc: Option<&Service>, backend: Option<&k8s_openapi::api::networking::v1::ServiceBackendPort>) -> Option<WantedPort> {
    let asked = || WantedPort { name: backend.and_then(|p| p.name.clone()), number: backend.and_then(|p| p.number) };
    let Some(ports) = svc.and_then(|svc| svc.spec.as_ref()).and_then(|spec| spec.ports.as_ref()) else {
        return Some(asked());
    };
    let found = ports.iter().find(|p| match backend {
        Some(b) if b.number.is_some() => Some(p.port) == b.number,
        Some(b) if b.name.is_some() => p.name == b.name,
        _ => true,
    });
    // A port the Service does not have leads nowhere, whatever the pods listen on.
    let found = found?;
    let number = match &found.target_port {
        Some(IntOrString::Int(n)) => Some(*n),
        // Each pod decides what the name means; only the slices know.
        Some(IntOrString::String(_)) => None,
        None => Some(found.port),
    };
    Some(WantedPort { name: Some(found.name.clone().unwrap_or_default()), number })
}

/// The certificates of an Ingress's `tls` section, each with the hosts it is listed for.
fn listed_certs(
    view: &Indexed<'_>,
    namespace: &str,
    spec: &k8s_openapi::api::networking::v1::IngressSpec,
) -> Vec<(Vec<String>, Arc<CertifiedKey>)> {
    let mut certs = Vec::new();
    for tls in spec.tls.iter().flatten() {
        let Some(secret) = tls.secret_name.as_ref().and_then(|name| view.secret(namespace, name)) else {
            continue;
        };
        if let Some(cert) = secret_cert(secret) {
            certs.push((tls.hosts.iter().flatten().map(|host| host.to_ascii_lowercase()).collect(), cert));
        }
    }
    certs
}

/// The certificate among an Ingress's `certs` for `host`, which it has a rule for.
fn cert_for_rule(host: &str, certs: &[(Vec<String>, Arc<CertifiedKey>)]) -> Option<Arc<CertifiedKey>> {
    let listed = |name: &str| certs.iter().find(|(hosts, _)| hosts.iter().any(|h| h == name)).map(|(_, cert)| cert);
    // Not listed under `tls`, or nothing is: any that is valid for the host will do, as in
    // ingress-nginx. Wildcards usually come this way.
    let valid = || certs.iter().map(|(_, cert)| cert).find(|cert| cert.covers(host));
    let wildcard = || listed(&format!("*.{}", host.split_once('.')?.1));
    listed(host).or_else(valid).or_else(wildcard).cloned()
}

/// An Ingress's certificate for a host.
struct CertClaim {
    host: String,
    namespace: String,
    ingress: String,
    cert: Arc<CertifiedKey>,
    /// The Ingress has a rule for the host, not only a mention under `tls`.
    has_rule: bool,
}

/// Who may name a host's certificate. Ingresses share hosts across namespaces, and a newer
/// one must not replace what the host is known by.
#[derive(Default)]
struct HostCerts {
    /// The namespace of the oldest Ingress with a rule for the host.
    owners: HashMap<String, String>,
    /// Oldest Ingress first.
    claims: Vec<CertClaim>,
}

impl HostCerts {
    /// Serve each host the first certificate of its owner's namespace: from an Ingress with a
    /// rule for it, else from one that only lists it. If the owner has none, another
    /// namespace with a rule for the host may bring one, as on ingress-nginx.
    fn install(self, plan: &mut Plan, rejected: &mut Vec<String>) {
        let Self { owners, mut claims } = self;
        let owner_of = |host: &str| {
            let wildcard = || owners.get(&format!("*.{}", host.split_once('.')?.1));
            owners.get(host).or_else(wildcard)
        };
        claims.sort_by_key(|claim| {
            let owned = owner_of(&claim.host).is_none_or(|owner| *owner == claim.namespace);
            (!owned, !claim.has_rule)
        });
        let mut served: HashMap<String, String> = HashMap::new();
        let mut refuse = |line: String| {
            // An Ingress with a rule for the host usually lists it too.
            if !rejected.contains(&line) {
                rejected.push(line);
            }
        };
        for CertClaim { host, namespace, ingress, cert, has_rule } in claims {
            let foreign = |by: &str| format!("{namespace}/{ingress}: its certificate for {host} is not used: namespace {by} has that host");
            if let Some(by) = served.get(&host) {
                if *by != namespace {
                    refuse(foreign(by));
                }
                continue;
            }
            if let Some(owner) = owner_of(&host).filter(|owner| **owner != namespace && !has_rule) {
                refuse(foreign(owner));
                continue;
            }
            plan.certs.insert(host.clone(), cert);
            served.insert(host, namespace);
        }
    }
}

/// Certificates in use, by the hash of what they were parsed from. Parsing them all again
/// for every change in the cluster took most of the time of a reconcile.
static PARSED: Mutex<Option<HashMap<[u8; 32], Weak<CertifiedKey>>>> = Mutex::new(None);

pub(crate) fn secret_cert(secret: &Secret) -> Option<Arc<CertifiedKey>> {
    let data = secret.data.as_ref()?;
    let crt = data.get("tls.crt")?.0.as_slice();
    let key = data.get("tls.key")?.0.as_slice();
    let mut hash = openssl::sha::Sha256::new();
    hash.update(&(crt.len() as u64).to_be_bytes());
    hash.update(crt);
    hash.update(key);
    let hash = hash.finish();
    let mut parsed = PARSED.lock().unwrap_or_else(|e| e.into_inner());
    let parsed = parsed.get_or_insert_default();
    if let Some(cert) = parsed.get(&hash).and_then(Weak::upgrade) {
        return Some(cert);
    }
    // With somebody else's key no handshake succeeds: better the default certificate.
    let cert = CertifiedKey::from_pem(crt, key).ok().filter(CertifiedKey::belongs_together).map(Arc::new)?;
    parsed.insert(hash, Arc::downgrade(&cert));
    Some(cert)
}

/// Drop what no plan uses any more. The plan being served holds on to its own.
fn forget_unused_certs() {
    if let Some(parsed) = PARSED.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        parsed.retain(|_, cert| cert.strong_count() > 0);
    }
}

fn index_hosts(plan: &mut Plan) {
    plan.exact_hosts.clear();
    plan.wildcards.clear();
    plan.catch_alls.clear();
    plan.host_patterns.clear();
    for (idx, host) in plan.hosts.iter().enumerate() {
        if host.name.is_empty() {
            plan.catch_alls.push(idx);
        } else if let Some(suffix) = host.name.strip_prefix("*.") {
            plan.wildcards.push((suffix.to_string(), idx, host.multi_label));
        } else {
            plan.exact_hosts.entry(host.name.clone()).or_default().push(idx);
        }
    }
    plan.wildcards.sort_by_key(|w| std::cmp::Reverse(w.0.len()));
}

fn affinity_of(ing: &Ingress, path: &str) -> Option<Affinity> {
    let plain = path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b));
    let mode = annotation(ing, "nginx.ingress.kubernetes.io/affinity")?;
    if mode != "cookie" {
        return None;
    }
    Some(Affinity {
        cookie: annotation(ing, "nginx.ingress.kubernetes.io/session-cookie-name").unwrap_or_else(|| "INGRESSCOOKIE".into()),
        max_age: annotation(ing, "nginx.ingress.kubernetes.io/session-cookie-max-age").and_then(|v| v.parse().ok()),
        // A pattern is no use as a cookie path.
        path: if plain { path.to_string() } else { "/".into() },
    })
}

fn cors_of(ing: &Ingress) -> Option<Cors> {
    // `enable-cors` is the ingress-nginx name; `cors-enable` is what earlier releases of
    // this project read, kept so those Ingresses keep working.
    let enabled = annotation(ing, "nginx.ingress.kubernetes.io/enable-cors")
        .or_else(|| annotation(ing, "nginx.ingress.kubernetes.io/cors-enable"))?;
    if !truthy(&enabled) {
        return None;
    }
    let mut cors = Cors::default();
    if let Some(v) = annotation(ing, "nginx.ingress.kubernetes.io/cors-allow-origin") {
        cors.allow_origins = Cors::parse_origins(&v);
    }
    if let Some(v) = annotation(ing, "nginx.ingress.kubernetes.io/cors-allow-methods") {
        cors.allow_methods = v;
    }
    if let Some(v) = annotation(ing, "nginx.ingress.kubernetes.io/cors-allow-headers") {
        cors.allow_headers = v;
    }
    if let Some(v) = annotation(ing, "nginx.ingress.kubernetes.io/cors-expose-headers") {
        cors.expose_headers = v;
    }
    if let Some(v) = annotation(ing, "nginx.ingress.kubernetes.io/cors-max-age") {
        cors.max_age = v;
    }
    if let Some(v) = annotation(ing, "nginx.ingress.kubernetes.io/cors-allow-credentials") {
        cors.allow_credentials = truthy(&v);
    }
    Some(cors)
}

/// A limit's value. Zero is no limit, as on ingress-nginx.
fn above_zero(value: Option<String>) -> Option<u32> {
    value?.trim().parse().ok().filter(|n| *n > 0)
}

/// Whether this controller serves `ing`, decided as ingress-nginx does: by
/// `ingressClassName`, else by the annotation from before it, which cert-manager still uses
/// for its challenges.
pub(crate) fn ingress_selected(ing: &Ingress, cfg: &WatchConfig) -> bool {
    let named = ing.spec.as_ref().and_then(|s| s.ingress_class_name.clone());
    match named.or_else(|| annotation(ing, "kubernetes.io/ingress.class")) {
        Some(class) => class == cfg.class_name,
        None => cfg.watch_without_class,
    }
}

fn snippet_present(ing: &Ingress) -> bool {
    SNIPPET_ANNOTATIONS.iter().any(|key| annotation(ing, key).is_some())
}

pub(super) fn annotation(ing: &Ingress, key: &str) -> Option<String> {
    ing.metadata.annotations.as_ref().and_then(|a| a.get(key)).cloned()
}

pub(super) fn object_name(meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> String {
    format!("{}/{}", meta.namespace.as_deref().unwrap_or(""), meta.name.as_deref().unwrap_or(""))
}

pub(super) fn truthy(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on")
}

fn parse_seconds(value: &str) -> Option<Duration> {
    let value = value.trim().trim_end_matches('s');
    let secs: u64 = value.parse().ok()?;
    Some(Duration::from_secs(secs))
}

/// `proxy-body-size`: like nginx's `client_max_body_size`, `0` disables the check.
pub fn parse_body_size(value: &str) -> Option<usize> {
    parse_size(value).map(|n| if n == 0 { usize::MAX } else { n })
}

pub fn parse_size(value: &str) -> Option<usize> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() || value == "0" {
        return Some(0);
    }
    let (num, mult) = if let Some(n) = value.strip_suffix('k') {
        (n, 1024usize)
    } else if let Some(n) = value.strip_suffix('m') {
        (n, 1024 * 1024)
    } else if let Some(n) = value.strip_suffix('g') {
        (n, 1024 * 1024 * 1024)
    } else {
        (value.as_str(), 1)
    };
    let n: usize = num.trim().parse().ok()?;
    Some(n.saturating_mul(mult))
}

/// Set the users of an Ingress that asks for basic auth, for callers without its Secret.
#[doc(hidden)]
pub fn apply_basic_auth(plan: &mut Plan, ing: &Ingress, auth: BasicAuth) {
    if annotation(ing, "nginx.ingress.kubernetes.io/auth-type").map(|v| v.to_ascii_lowercase()).as_deref() != Some("basic") {
        return;
    }
    let namespace = ing.metadata.namespace.clone().unwrap_or_default();
    let name = ing.metadata.name.clone().unwrap_or_default();
    let auth = Arc::new(with_realm(auth, ing));
    let denied = denied_anyway(ing);
    for host in &mut plan.hosts {
        for path in &mut host.paths {
            if path.namespace == namespace && path.ingress == name {
                path.auth = Some(Arc::clone(&auth));
                path.denied = denied;
            }
        }
    }
}

/// Load-balance policy stored on the backend must follow the ingress annotation.
/// Called after [`compile`] so tests can inspect the set.
pub fn backend_policy(plan: &Plan, id: &str) -> Option<LbPolicy> {
    plan.backends.get(id).map(|h| h.set.load().policy.clone())
}

/// EndpointSlices for ExternalName Services, from the addresses their names resolve to
/// (`resolved`, by `namespace/name`), so they are balanced like any other Service.
pub(crate) fn external_slices(
    services: &[Service],
    resolved: &std::collections::BTreeMap<String, Vec<std::net::IpAddr>>,
) -> Vec<EndpointSlice> {
    use k8s_openapi::api::discovery::v1::{Endpoint, EndpointPort};
    let mut out = Vec::new();
    for svc in services {
        let Some(addresses) = resolved.get(&object_name(&svc.metadata)).filter(|a| !a.is_empty()) else {
            continue;
        };
        let ports = svc.spec.as_ref().and_then(|spec| spec.ports.as_deref()).unwrap_or(&[]);
        let ports = ports.iter().map(|p| {
            let number = match &p.target_port {
                Some(IntOrString::Int(n)) if *n > 0 => *n,
                _ => p.port,
            };
            EndpointPort { name: Some(p.name.clone().unwrap_or_default()), port: Some(number), ..Default::default() }
        });
        let mut slice = EndpointSlice {
            endpoints: Some(vec![Endpoint { addresses: addresses.iter().map(ToString::to_string).collect(), ..Default::default() }]),
            ports: Some(ports.collect()),
            ..Default::default()
        };
        slice.metadata.namespace = svc.metadata.namespace.clone();
        let label = ("kubernetes.io/service-name".to_string(), svc.metadata.name.clone().unwrap_or_default());
        slice.metadata.labels = Some([label].into());
        out.push(slice);
    }
    out
}

/// ExternalName Services that Ingresses use: `namespace/name` and the name to resolve.
pub(crate) fn external_names(ingresses: &[Ingress], services: &[Service]) -> Vec<(String, String)> {
    let mut used = HashSet::new();
    for ing in ingresses {
        let Some(spec) = &ing.spec else { continue };
        let paths = spec.rules.iter().flatten().filter_map(|r| r.http.as_ref()).flat_map(|http| &http.paths).map(|p| &p.backend);
        for backend in paths.chain(&spec.default_backend) {
            if let Some(svc) = &backend.service {
                used.insert(format!("{}/{}", ing.metadata.namespace.as_deref().unwrap_or(""), svc.name));
            }
        }
    }
    let external = services.iter().filter_map(|svc| {
        let spec = svc.spec.as_ref().filter(|spec| spec.type_.as_deref() == Some("ExternalName"))?;
        Some((object_name(&svc.metadata), spec.external_name.clone()?))
    });
    external.filter(|(id, _)| used.contains(id)).collect()
}

#[cfg(test)]
mod external_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn external_name_services_become_endpoints() {
        let services: Vec<Service> = serde_json::from_value(json!([
            {"metadata": {"name": "ext", "namespace": "s"}, "spec": {"type": "ExternalName", "externalName": "db.example", "ports": [{"port": 80, "targetPort": 8443}]}},
            {"metadata": {"name": "unused", "namespace": "s"}, "spec": {"type": "ExternalName", "externalName": "x.example"}},
            {"metadata": {"name": "plain", "namespace": "s"}, "spec": {"ports": [{"port": 80}]}}
        ]))
        .unwrap();
        let backend =
            |name: &str| json!({"path": "/", "pathType": "Prefix", "backend": {"service": {"name": name, "port": {"number": 80}}}});
        let ingress: Ingress =
            serde_json::from_value(json!({"metadata": {"name": "i", "namespace": "s"}, "spec": {"ingressClassName": "nginx",
            "rules": [{"host": "a", "http": {"paths": [backend("ext"), backend("plain")]}}]}}))
            .unwrap();
        let ingresses = [ingress];
        assert_eq!(external_names(&ingresses, &services), [("s/ext".to_string(), "db.example".to_string())]);
        let resolved = [("s/ext".to_string(), vec!["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()])].into();
        let slices = external_slices(&services, &resolved);
        let view = ClusterView {
            ingresses: &ingresses,
            services: &services,
            slices: &slices,
            secrets: &[],
            config: None,
            default_secret: None,
            gateway_classes: &[],
            gateways: &[],
            http_routes: &[],
            grants: &[],
            namespaces: &[],
        };
        let found: Vec<String> = service_endpoints(&Indexed::new(&view), "s", "ext", Some(80)).iter().map(ToString::to_string).collect();
        assert_eq!(found, ["192.0.2.7:8443", "[2001:db8::7]:8443"]);
    }

    #[test]
    fn hsts_and_header_names_come_from_the_configmap() {
        let plan = |data: serde_json::Value| {
            let config: ConfigMap = serde_json::from_value(json!({"data": data})).unwrap();
            let mut plan = Plan::empty();
            apply_configmap(&mut plan, Some(&config), &mut Vec::new());
            (plan.hsts, plan.underscores_in_headers)
        };
        assert_eq!(plan(json!({"ssl-redirect": "true"})), (None, false));
        assert_eq!(plan(json!({"hsts": "true"})), (Some("max-age=31536000; includeSubDomains".into()), false));
        let all = json!({"hsts": "true", "hsts-max-age": "60", "hsts-include-subdomains": "false", "hsts-preload": "true", "enable-underscores-in-headers": "true"});
        assert_eq!(plan(all), (Some("max-age=60; preload".into()), true));
    }
}
