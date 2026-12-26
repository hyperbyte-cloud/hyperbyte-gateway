use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use kube::Client;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;

use crate::controller::changes::{Changes, Kind, ALL_KINDS};
use crate::controller::compile::{compile, ClusterView, WatchConfig};
use crate::controller::events;
use crate::controller::gateway::{self, Gateway, GatewayClass, GatewayReport, HTTPRoute, ReferenceGrant};
use crate::controller::status::{publish_addresses, status_changed, status_from_addresses};
use crate::plan::Plan;
use crate::runtime::proxy::reuse_handles;

#[derive(Clone, Debug)]
pub struct Flags {
    pub ingress_class: String,
    pub controller_class: String,
    pub configmap: Option<String>,
    pub publish_service: Option<String>,
    pub default_ssl_certificate: Option<String>,
    pub watch_ingress_without_class: bool,
    pub election_id: String,
    pub election_namespace: String,
    pub http_port: u16,
    pub https_port: u16,
    pub identity: String,
    /// Address written on Gateway status when the publish Service has none. Used on kind.
    pub status_address: Option<String>,
    /// Data-plane mode: serve only this Gateway (`namespace/name`).
    pub gateway: Option<String>,
    pub gateway_mode: GatewayMode,
    /// Image for provisioned data planes.
    pub dataplane_image: Option<String>,
    /// Controller: port of the config channel data planes dial.
    pub config_port: u16,
    /// Controller: `namespace/name` of the Service in front of the config channel. Its
    /// namespace also holds the channel's CA Secret.
    pub config_service: String,
    /// Data plane: `host:port` of the controller's config channel. A data plane never
    /// talks to the Kubernetes API.
    pub controller: Option<String>,
    /// Data plane: the projected ServiceAccount token presented to the controller.
    pub controller_token: std::path::PathBuf,
}

/// Name of the Secret holding the config channel's CA, in the config Service's namespace.
pub const CA_SECRET: &str = "hyperbyte-gateway-config-ca";

/// The controller side of the config channel.
struct PushState {
    store: crate::controller::push::Store,
    endpoint: crate::controller::provision::ControllerEndpoint,
}

/// Where Gateway traffic is served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayMode {
    /// One data plane per Gateway, provisioned by the controller (like Istio and NGINX Gateway Fabric).
    Provisioned,
    /// Every Gateway in this process, on its address. Run one Gateway per controller.
    Shared,
}

pub struct Controller {
    pub flags: Flags,
    pub plan: Arc<ArcSwap<Plan>>,
    pub leader: Arc<AtomicBool>,
    /// Readiness: set once the first config is compiled and stored.
    pub ready: Arc<AtomicBool>,
}

#[async_trait]
impl BackgroundService for Controller {
    async fn start(&self, shutdown: ShutdownWatch) {
        if self.flags.gateway.is_some() {
            self.run_dataplane(shutdown).await;
            return;
        }
        let config = match kube::Config::infer().await {
            Ok(config) => config,
            Err(err) => {
                log::error!("kubernetes client unavailable: {err}");
                return;
            }
        };
        self.run_controller(config, PATIENCE, shutdown).await;
    }
}

/// Reconcile at least this often, for what no event announces: drift in provisioned
/// objects, status written by others.
const RESYNC: Duration = Duration::from_secs(30);

/// How long the API server may stay silent before its connection counts as dead. The client
/// itself would wait for ever.
#[derive(Clone, Copy)]
struct Patience {
    request: Duration,
    watch: Duration,
}

/// A watch hears at least a bookmark about once a minute.
const PATIENCE: Patience = Patience { request: Duration::from_secs(20), watch: Duration::from_secs(120) };

/// A client that gives up on a connection that says nothing for `silence`.
fn impatient(config: &kube::Config, silence: Duration) -> Result<Client, kube::Error> {
    let mut config = config.clone();
    config.connect_timeout = Some(Duration::from_secs(10));
    config.read_timeout = Some(silence);
    // Counted from the request, not from when its connection was last used.
    config.reset_reader_on_write = true;
    Client::try_from(config)
}

/// Whether this replica leads, and since when it has not been able to say so.
#[derive(Default)]
struct Leadership {
    renewed: Option<tokio::time::Instant>,
}

impl Leadership {
    /// Take the result of a renewal at `now`. Another replica leads once the lease has run
    /// out, so one that could not be renewed for that long is over.
    fn after(&mut self, controller: &Controller, renewal: Result<bool, anyhow::Error>, now: tokio::time::Instant) -> bool {
        let leader = match renewal {
            Ok(leader) => {
                self.renewed = Some(now);
                leader
            }
            Err(err) => {
                log::warn!("lease: {err:#}");
                controller.leader.load(Ordering::Relaxed) && self.renewed.is_some_and(|at| now.duration_since(at) < LEASE)
            }
        };
        controller.leader.store(leader, Ordering::Relaxed);
        crate::metrics::set_leader(leader);
        leader
    }
}

/// How long a lease holds without being renewed.
const LEASE: Duration = Duration::from_secs(15);

/// The cluster as last listed. Each kind is listed again only once it has changed.
#[derive(Default)]
struct Cluster {
    ingresses: Vec<Ingress>,
    services: Vec<Service>,
    slices: Vec<EndpointSlice>,
    /// Only Secrets that can hold a certificate or users; the rest are not kept in memory.
    secrets: Vec<Secret>,
    classes: Vec<GatewayClass>,
    gateways: Vec<Gateway>,
    routes: Vec<HTTPRoute>,
    grants: Vec<ReferenceGrant>,
    namespaces: Vec<Namespace>,
    external: External,
    /// The kinds that were listed at least once, as their bits.
    listed: u32,
}

/// List `into`'s kind again if it changed. On failure it stays marked and keeps its items.
async fn refresh<T>(client: &Client, changes: &Changes, kind: Kind, optional: bool, into: &mut Vec<T>) -> Result<(), anyhow::Error>
where
    T: kube::Resource + Clone + std::fmt::Debug + serde::de::DeserializeOwned,
    T::DynamicType: Default,
{
    if !changes.take(kind) {
        return Ok(());
    }
    let api = Api::<T>::all(client.clone());
    let listed =
        if optional { list_optional(api).await } else { api.list(&ListParams::default()).await.map(|list| list.items).map_err(Into::into) };
    match listed {
        Ok(mut items) => {
            items.iter_mut().for_each(|item| item.meta_mut().managed_fields = None);
            *into = items;
            Ok(())
        }
        Err(err) => {
            changes.put_back(kind);
            Err(err.context(format!("list {kind:?}")))
        }
    }
}

impl Cluster {
    /// List what changed. One kind that fails does not keep the others from being listed.
    /// Whether every kind has been listed by now is for [`Cluster::complete`] to say.
    async fn refresh(&mut self, client: &Client, changes: &Changes) -> Result<(), anyhow::Error> {
        let mut result = Ok(());
        macro_rules! refresh {
            ($($kind:ident $optional:literal $into:ident),* $(,)?) => {$(
                match refresh(client, changes, Kind::$kind, $optional, &mut self.$into).await {
                    Ok(()) => self.listed |= Kind::$kind as u32,
                    Err(err) if result.is_ok() => result = Err(err),
                    Err(err) => log::warn!("{err:#}"),
                }
            )*};
        }
        refresh!(
            Ingress false ingresses,
            Service false services,
            EndpointSlice false slices,
            Secret false secrets,
            GatewayClass true classes,
            Gateway true gateways,
            HttpRoute true routes,
            ReferenceGrant true grants,
            Namespace true namespaces,
        );
        self.secrets.retain(|s| s.data.as_ref().is_some_and(|d| d.contains_key("tls.crt") || d.contains_key("auth")));
        result
    }

    /// Without one kind, everything it holds would be answered with 404.
    fn complete(&self) -> bool {
        self.listed == ALL_KINDS
    }
}
/// What each ExternalName Service (`namespace/name`) resolved to.
type Lookups = Vec<(String, Result<Vec<std::net::IpAddr>, String>)>;

/// The addresses of the ExternalName Services that Ingresses use. They are looked up beside
/// the reconcile loop: a slow DNS server must not hold up everyone else's changes.
struct External {
    addresses: std::collections::BTreeMap<String, Vec<std::net::IpAddr>>,
    /// The latest lookup: what for, and when it started.
    asked: Option<(Vec<(String, String)>, tokio::time::Instant)>,
    /// What the cluster needs now.
    wanted: Vec<(String, String)>,
    running: bool,
    send: tokio::sync::mpsc::Sender<Lookups>,
    found: tokio::sync::mpsc::Receiver<Lookups>,
}

impl Default for External {
    fn default() -> Self {
        let (send, found) = tokio::sync::mpsc::channel(1);
        Self { addresses: Default::default(), asked: None, wanted: Vec::new(), running: false, send, found }
    }
}

impl External {
    /// Start looking up `names` (`namespace/name`, DNS name) if they are new or were last
    /// looked up a while ago.
    fn look_up(&mut self, names: Vec<(String, String)>) {
        self.wanted.clone_from(&names);
        self.addresses.retain(|id, _| names.iter().any(|(known, _)| known == id));
        let current = self.asked.as_ref().is_some_and(|(asked, at)| *asked == names && at.elapsed() < RESYNC);
        if self.running || current || names.is_empty() {
            return;
        }
        self.asked = Some((names.clone(), tokio::time::Instant::now()));
        self.running = true;
        let send = self.send.clone();
        tokio::spawn(async move {
            let lookups = names.into_iter().map(|(id, name)| async move { (id, resolve(&name).await) });
            let _ = send.send(futures_util::future::join_all(lookups).await).await;
        });
    }

    /// Take the results of a lookup. A name that failed keeps its last addresses. Returns
    /// whether anything changed, or names were added meanwhile.
    fn take(&mut self, lookups: Lookups) -> bool {
        self.running = false;
        let mut changed = self.asked.as_ref().is_some_and(|(asked, _)| *asked != self.wanted);
        for (id, addresses) in lookups {
            match addresses {
                Ok(addresses) => changed |= self.addresses.insert(id, addresses.clone()) != Some(addresses),
                Err(err) => log::warn!("Service {id}: {err}"),
            }
        }
        changed
    }
}

async fn resolve(name: &str) -> Result<Vec<std::net::IpAddr>, String> {
    let found = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((name, 0))).await {
        Ok(Ok(found)) => found.map(|a| a.ip().to_canonical()).collect::<std::collections::BTreeSet<_>>(),
        Ok(Err(err)) => return Err(format!("{name}: {err}")),
        Err(_) => return Err(format!("{name}: timed out")),
    };
    let (usable, own): (Vec<_>, Vec<_>) = found.into_iter().partition(may_be_a_backend);
    if !own.is_empty() {
        log::error!("externalName {name}: {own:?} not used: loopback and link-local addresses are the gateway's own");
    }
    Ok(usable)
}

/// Kubernetes refuses these in EndpointSlices. Through a name they would lead to ports inside
/// the gateway's pod, or to the cloud's metadata service.
fn may_be_a_backend(ip: &std::net::IpAddr) -> bool {
    let link_local = match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        std::net::IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    // Amazon's metadata service over IPv6 is in a private range.
    let metadata = *ip == std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254));
    !(metadata || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || link_local)
}

/// `items`' object named by `spec` (`namespace/name`).
fn find_ref<'a, T: kube::Resource>(items: &'a [T], spec: Option<&str>) -> Result<Option<&'a T>, anyhow::Error> {
    let Some(spec) = spec else {
        return Ok(None);
    };
    let (ns, name) = split_ref(spec)?;
    Ok(items.iter().find(|i| i.meta().namespace.as_deref() == Some(ns) && i.meta().name.as_deref() == Some(name)))
}

impl Controller {
    async fn run_controller(&self, config: kube::Config, patience: Patience, mut shutdown: ShutdownWatch) {
        let (client, watching) = match (impatient(&config, patience.request), impatient(&config, patience.watch)) {
            (Ok(client), Ok(watching)) => (client, watching),
            (Err(err), _) | (_, Err(err)) => {
                log::error!("kubernetes client unavailable: {err}");
                return;
            }
        };
        let changes = crate::controller::changes::spawn(&watching);
        for kind in [
            Kind::Ingress,
            Kind::Service,
            Kind::EndpointSlice,
            Kind::Secret,
            Kind::GatewayClass,
            Kind::Gateway,
            Kind::HttpRoute,
            Kind::ReferenceGrant,
            Kind::Namespace,
        ] {
            changes.mark(kind);
        }
        let push = if self.flags.gateway_mode == GatewayMode::Provisioned {
            tokio::select! {
                state = start_config_channel(&client, &self.flags) => Some(state),
                _ = shutdown.changed() => return,
            }
        } else {
            None
        };
        let mut cluster = Cluster::default();
        let mut config: Option<ConfigMap> = None;
        let mut leadership = Leadership::default();
        // When the last reconcile succeeded, and whether this replica led then.
        let mut done: Option<(tokio::time::Instant, bool)> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let mut renew = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                _ = renew.tick() => {
                    let renewal = renew_lease(&client, &self.flags).await;
                    leadership.after(self, renewal, tokio::time::Instant::now());
                    continue;
                }
                _ = tick.tick() => {}
                Some(lookups) = cluster.external.found.recv() => {
                    if !cluster.external.take(lookups) {
                        continue;
                    }
                    done = None;
                }
                // Let a burst of related changes land before compiling.
                _ = changes.notified() => tokio::time::sleep(Duration::from_millis(50)).await,
            }
            // One small object, and not worth a watch: read it every time.
            let latest = match load_configmap(&client, self.flags.configmap.as_deref()).await {
                Ok(latest) => latest,
                Err(err) => {
                    log::warn!("reconcile: {err:#}");
                    crate::metrics::config_failed();
                    continue;
                }
            };
            let leader = self.leader.load(Ordering::Relaxed);
            let current = done.is_some_and(|(at, led)| at.elapsed() < RESYNC && led == leader);
            if current && !changes.any() && latest == config {
                continue;
            }
            if latest != config {
                for finding in latest.iter().flat_map(crate::controller::annotations::audit_configmap) {
                    log::warn!("ConfigMap: {}", finding.message);
                }
            }
            if latest != config && believes_everyone(latest.as_ref()) {
                log::warn!("ConfigMap: use-forwarded-headers without proxy-real-ip-cidr believes what any client says about its address");
            }
            config = latest;
            let result = match cluster.refresh(&client, &changes).await {
                Err(err) if !cluster.complete() => Err(err),
                // A kind that could not be listed is served as it last was, and tried again.
                listed => {
                    let names = crate::controller::compile::external_names(&cluster.ingresses, &cluster.services);
                    let first = cluster.external.asked.is_none();
                    cluster.external.look_up(names);
                    // A new replica waits a moment, not to start out without these backends.
                    if first && cluster.external.running {
                        if let Ok(Some(lookups)) = tokio::time::timeout(Duration::from_secs(2), cluster.external.found.recv()).await {
                            cluster.external.take(lookups);
                        }
                    }
                    self.reconcile(&client, push.as_ref(), &cluster, config.as_ref()).await.and(listed)
                }
            };
            done = match result {
                Ok(()) => Some((tokio::time::Instant::now(), leader)),
                Err(err) => {
                    log::warn!("reconcile: {err:#}");
                    crate::metrics::config_failed();
                    None
                }
            };
        }
    }

    /// Compile and serve `cluster`, then publish what follows from it. Serving comes first:
    /// no failed write to the API may keep new routes from traffic. An error means some
    /// write failed; the caller retries.
    async fn reconcile(
        &self,
        client: &Client,
        push: Option<&PushState>,
        cluster: &Cluster,
        config: Option<&ConfigMap>,
    ) -> Result<(), anyhow::Error> {
        let Cluster { ingresses, services, slices, secrets, classes, gateways, routes, grants, namespaces, external, listed: _ } = cluster;
        let with_external;
        let external = &external.addresses;
        let slices = if external.is_empty() {
            slices
        } else {
            with_external = [slices.as_slice(), &crate::controller::compile::external_slices(services, external)].concat();
            &with_external
        };
        let default_secret = find_ref(secrets, self.flags.default_ssl_certificate.as_deref())?;
        let cfg = WatchConfig {
            class_name: self.flags.ingress_class.clone(),
            controller_name: self.flags.controller_class.clone(),
            watch_without_class: self.flags.watch_ingress_without_class,
            http_port: self.flags.http_port,
            https_port: self.flags.https_port,
            only_gateway: None,
            serve_gateways: self.flags.gateway_mode == GatewayMode::Shared,
        };
        let view = ClusterView {
            ingresses,
            services,
            slices,
            secrets,
            config,
            default_secret,
            gateway_classes: classes,
            gateways,
            http_routes: routes,
            grants,
            namespaces,
        };
        let mut compiled = compile(&cfg, &view);
        for line in &compiled.rejected {
            log::error!("{line}");
        }
        let leader = self.leader.load(Ordering::Relaxed);
        log::debug!(
            "reconcile: leader={leader} gateways={} classes={} report_gateways={}",
            gateways.len(),
            classes.len(),
            compiled.gateway.gateways.len()
        );
        let publish_service = self.flags.publish_service.as_deref();
        let from_service = match find_ref(services, publish_service)? {
            Some(svc) => service_addresses(svc),
            None => Vec::new(),
        };
        if let (Some(name), true) = (publish_service, from_service.is_empty()) {
            log::debug!("publish Service {name} is missing or has no address");
        }
        let status_address = self.flags.status_address.as_deref();
        let addresses = crate::controller::status::with_status_address(from_service, status_address);
        let provisioned = self.flags.gateway_mode == GatewayMode::Provisioned;
        if !provisioned {
            gateway::bind_gateway_addresses(&mut compiled.plan, &mut compiled.gateway, &addresses);
        }
        compiled.plan.https_port = self.flags.https_port;
        reuse_handles(&self.plan.load(), &mut compiled.plan);
        self.plan.store(Arc::new(compiled.plan));
        // Ready for good: if the API server goes away, what is served is still right.
        self.ready.store(true, Ordering::Relaxed);
        crate::metrics::config_served(compiled.rejected.len());
        let mut report = compiled.gateway;

        if let Some(push) = push {
            // Every replica serves the channel, so every replica publishes; only the leader provisions.
            let snapshots = crate::controller::provision::gateways_to_provision(classes, gateways, &cfg.controller_name)
                .into_iter()
                .map(|gw| {
                    (
                        crate::controller::provision::dataplane_identity(gw, &gw.spec.gateway_class_name),
                        crate::controller::snapshot::snapshot_for(&view, gw),
                    )
                })
                .collect();
            push.store.publish(snapshots);
        }
        if !leader {
            return Ok(());
        }
        report_annotations(client, ingresses, &cfg, &self.flags.identity).await;
        // Ingress status is written only when something says what to publish.
        let mut failed = 0;
        if publish_service.is_some() || status_address.is_some() {
            failed += update_statuses(client, ingresses, &cfg, &addresses).await;
        }
        if let (true, Some(push)) = (provisioned, push) {
            match &self.flags.dataplane_image {
                Some(image) => {
                    let by_gateway = provision_dataplanes(client, classes, gateways, services, &cfg, image, &push.endpoint).await;
                    gateway::bind_provisioned_addresses(&mut report, &by_gateway);
                }
                None => log::warn!("--dataplane-image is not set; Gateways are not provisioned"),
            }
        }
        failed += apply_gateway_status(client, &report, &self.flags.controller_class).await;
        anyhow::ensure!(failed == 0, "{failed} status updates failed");
        Ok(())
    }
}

/// Apply one data plane per Gateway of our classes and return each Gateway's
/// load-balancer addresses keyed by `namespace/name`. A deleted Gateway's objects are
/// garbage-collected through their owner reference.
async fn provision_dataplanes(
    client: &Client,
    classes: &[GatewayClass],
    gateways: &[Gateway],
    services: &[Service],
    cfg: &WatchConfig,
    image: &str,
    endpoint: &crate::controller::provision::ControllerEndpoint,
) -> std::collections::HashMap<String, Vec<k8s_openapi::api::networking::v1::IngressLoadBalancerIngress>> {
    static APPLIED: std::sync::OnceLock<crate::controller::provision::AppliedCache> = std::sync::OnceLock::new();
    let applied = APPLIED.get_or_init(Default::default);
    use crate::controller::provision::{self, dataplane_objects, listener_ports};
    use k8s_openapi::api::apps::v1::Deployment;
    use k8s_openapi::api::core::v1::ServiceAccount;

    let params = PatchParams::apply("hyperbyte-gateway").force();
    let mut addresses = std::collections::HashMap::new();
    let mut live = std::collections::HashSet::new();
    for gw in provision::gateways_to_provision(classes, gateways, &cfg.controller_name) {
        let (Some(ns), Some(name)) = (gw.metadata.namespace.clone(), gw.metadata.name.clone()) else {
            continue;
        };
        let dp = dataplane_objects(gw, &gw.spec.gateway_class_name, image, &listener_ports(gw), endpoint);
        let dp_name = provision::dataplane_name(&name, &gw.spec.gateway_class_name);
        let key = format!("{ns}/{name}");
        live.insert(key.clone());
        // The Service is already in the reconcile's list; no extra request for the address.
        let lb = services
            .iter()
            .find(|s| s.metadata.namespace.as_deref() == Some(ns.as_str()) && s.metadata.name.as_deref() == Some(dp_name.as_str()))
            .and_then(|s| s.status.clone())
            .and_then(|s| s.load_balancer)
            .and_then(|l| l.ingress)
            .unwrap_or_default();
        addresses.insert(key.clone(), publish_addresses(&lb));
        if !applied.needs_apply(&key, provision::fingerprint(&dp), std::time::Instant::now()) {
            continue;
        }
        let result: Result<(), kube::Error> = async {
            Api::<ServiceAccount>::namespaced(client.clone(), &ns).patch(&dp_name, &params, &Patch::Apply(&dp.service_account)).await?;
            Api::<Deployment>::namespaced(client.clone(), &ns).patch(&dp_name, &params, &Patch::Apply(&dp.deployment)).await?;
            Api::<Service>::namespaced(client.clone(), &ns).patch(&dp_name, &params, &Patch::Apply(&dp.service)).await?;
            Ok(())
        }
        .await;
        if let Err(err) = result {
            applied.forget(&key);
            log::warn!("data plane for {ns}/{name}: {err}");
        }
    }
    applied.retain_keys(&live);
    addresses
}

impl Controller {
    /// Data-plane mode: compile what the controller pushes. No Kubernetes API access.
    async fn run_dataplane(&self, mut shutdown: ShutdownWatch) {
        use crate::controller::push;
        let Some(address) = self.flags.controller.clone() else {
            log::error!("--gateway needs --controller: data planes take their config from the controller");
            return;
        };
        let ca_pem = match std::env::var(push::CA_ENV) {
            Ok(pem) if !pem.trim().is_empty() => pem.into_bytes(),
            _ => {
                log::error!("{} is not set; cannot verify the controller", push::CA_ENV);
                return;
            }
        };
        let server_name = address.rsplit_once(':').map(|(host, _)| host).unwrap_or(&address).to_string();
        let sub = push::Subscription { address, server_name, ca_pem, token_path: self.flags.controller_token.clone() };
        let (flags, plan, ready) = (self.flags.clone(), Arc::clone(&self.plan), Arc::clone(&self.ready));
        let stream = push::run(sub, move |snapshot| {
            let next = dataplane_plan(&flags, &snapshot, &plan.load());
            log::info!(
                "config from controller: {} routes, {} services, {} certificates -> {} hosts",
                snapshot.http_routes.len(),
                snapshot.services.len(),
                snapshot.secrets.len(),
                next.hosts.len()
            );
            plan.store(Arc::new(next));
            crate::metrics::config_served(0);
            ready.store(true, Ordering::Relaxed);
        });
        tokio::select! {
            _ = stream => {}
            _ = shutdown.changed() => {}
        }
    }
}

/// The plan a data plane serves for `snapshot`.
pub fn dataplane_plan(flags: &Flags, snapshot: &crate::controller::snapshot::Snapshot, previous: &Plan) -> Plan {
    let cfg = WatchConfig {
        class_name: flags.ingress_class.clone(),
        controller_name: flags.controller_class.clone(),
        watch_without_class: false,
        http_port: flags.http_port,
        https_port: flags.https_port,
        only_gateway: flags.gateway.clone(),
        serve_gateways: true,
    };
    let mut compiled = compile(&cfg, &snapshot.view());
    for line in &compiled.rejected {
        log::error!("{line}");
    }
    reuse_handles(previous, &mut compiled.plan);
    compiled.plan.https_port = flags.https_port;
    compiled.plan
}

/// Load (or, first time, create) the channel CA, then serve the channel on every replica.
/// Retries until the API answers.
async fn start_config_channel(client: &Client, flags: &Flags) -> PushState {
    use crate::controller::{provision::ControllerEndpoint, push};
    let (ns, svc) = flags.config_service.split_once('/').unwrap_or(("hyperbyte-gateway", flags.config_service.as_str()));
    let host = format!("{svc}.{ns}.svc");
    let store = push::Store::default();
    loop {
        let result: anyhow::Result<PushState> = async {
            let ca = ensure_ca(client, ns).await?;
            let names = [host.clone(), format!("{host}.cluster.local")];
            let ca_pem = String::from_utf8(ca.cert_pem()?)?;
            let listener = crate::listen_everywhere(flags.config_port).await?;
            tokio::spawn(push::serve(
                listener,
                move || ca.issue_server(&names),
                store.clone(),
                Arc::new(push::TokenReviewer::new(client.clone())),
                push::ServeOptions::default(),
            ));
            log::info!("config channel listening on :{} as {host}", flags.config_port);
            Ok(PushState {
                store: store.clone(),
                endpoint: ControllerEndpoint { address: format!("{host}:{}", flags.config_port), ca_pem },
            })
        }
        .await;
        match result {
            Ok(state) => return state,
            Err(err) => log::warn!("config channel: {err:#}; retrying"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The CA in Secret `CA_SECRET`, created by whichever replica gets there first.
async fn ensure_ca(client: &Client, ns: &str) -> anyhow::Result<crate::controller::ca::Ca> {
    use crate::controller::ca::{Ca, CA_CERT_KEY, CA_KEY_KEY};
    use k8s_openapi::ByteString;
    let api: Api<Secret> = Api::namespaced(client.clone(), ns);
    let parse = |secret: &Secret| -> anyhow::Result<Ca> {
        let data = secret.data.clone().unwrap_or_default();
        let (Some(cert), Some(key)) = (data.get(CA_CERT_KEY), data.get(CA_KEY_KEY)) else {
            anyhow::bail!("{ns}/{CA_SECRET} lacks {CA_CERT_KEY} or {CA_KEY_KEY}");
        };
        Ca::from_pem(&cert.0, &key.0)
    };
    if let Some(secret) = api.get_opt(CA_SECRET).await? {
        return parse(&secret);
    }
    let ca = Ca::generate()?;
    let secret = Secret {
        metadata: ObjectMeta { name: Some(CA_SECRET.into()), namespace: Some(ns.into()), ..ObjectMeta::default() },
        type_: Some("Opaque".into()),
        data: Some([(CA_CERT_KEY.to_string(), ByteString(ca.cert_pem()?)), (CA_KEY_KEY.to_string(), ByteString(ca.key_pem()?))].into()),
        ..Secret::default()
    };
    match api.create(&PostParams::default(), &secret).await {
        Ok(_) => {
            log::info!("created config channel CA {ns}/{CA_SECRET}");
            Ok(ca)
        }
        // Another replica won the race: use its CA.
        Err(kube::Error::Api(err)) if err.code == 409 => parse(&api.get(CA_SECRET).await?),
        Err(err) => Err(err.into()),
    }
}

/// Warning Events for annotations that will not behave as on ingress-nginx, once per
/// annotation value on each Ingress. Failures are logged; they never stop reconciliation.
async fn report_annotations(client: &Client, ingresses: &[Ingress], cfg: &WatchConfig, identity: &str) {
    static LOG: std::sync::OnceLock<events::EventLog> = std::sync::OnceLock::new();
    let log = LOG.get_or_init(events::EventLog::default);
    for ing in ingresses {
        let findings = events::reportable(ing, cfg);
        for f in log.unreported(ing, &findings) {
            let event = events::event_for(ing, &f, identity);
            let (Some(ns), Some(name)) = (event.metadata.namespace.clone(), event.metadata.name.clone()) else {
                continue;
            };
            let api: Api<k8s_openapi::api::events::v1::Event> = Api::namespaced(client.clone(), &ns);
            if let Err(err) = api.patch(&name, &PatchParams::apply("hyperbyte-gateway").force(), &Patch::Apply(&event)).await {
                log::warn!("event for {ns}/{name}: {err}");
            }
        }
    }
    log.forget_missing(ingresses.iter().filter_map(|i| i.metadata.uid.as_deref()));
}

async fn list_optional<T>(api: Api<T>) -> Result<Vec<T>, anyhow::Error>
where
    T: kube::Resource + Clone + std::fmt::Debug + serde::de::DeserializeOwned,
{
    match api.list(&ListParams::default()).await {
        Ok(list) => Ok(list.items),
        Err(kube::Error::Api(err)) if err.code == 404 || err.code == 403 => {
            log::debug!("skip list: {err}");
            Ok(Vec::new())
        }
        Err(err) => Err(err.into()),
    }
}

/// Returns how many writes failed; one failure does not hold up the others.
async fn apply_gateway_status(client: &Client, report: &GatewayReport, controller: &str) -> usize {
    let mut failed = 0;
    for item in &report.classes {
        let api: Api<GatewayClass> = Api::all(client.clone());
        let current = api.get(&item.name).await.ok().and_then(|c| c.status);
        if let Some(status) = status_to_write(item.status.clone(), current.as_ref()) {
            failed += patch_status(&api, &item.name, &status).await;
        }
    }
    for item in &report.gateways {
        let Some(namespace) = item.namespace.as_deref() else {
            continue;
        };
        let api: Api<Gateway> = Api::namespaced(client.clone(), namespace);
        let current = api.get(&item.name).await.ok().and_then(|c| c.status);
        let status = keep_foreign_conditions(item.status.clone(), current.as_ref());
        if let Some(status) = status_to_write(status, current.as_ref()) {
            failed += patch_status(&api, &item.name, &status).await;
        }
    }
    for item in &report.routes {
        let Some(namespace) = item.namespace.as_deref() else {
            continue;
        };
        let api: Api<HTTPRoute> = Api::namespaced(client.clone(), namespace);
        let current = api.get(&item.name).await.ok().and_then(|c| c.status);
        let status = keep_foreign_parents(item.status.clone(), current.as_ref(), controller);
        if let Some(status) = status_to_write(status, current.as_ref()) {
            failed += patch_status(&api, &item.name, &status).await;
        }
    }
    failed
}

fn keep_foreign_conditions(mut status: serde_json::Value, current: Option<&serde_json::Value>) -> serde_json::Value {
    let Some(current) = current else {
        return status;
    };
    if let (Some(existing), Some(ours)) =
        (current.get("conditions").and_then(|items| items.as_array()), status.get_mut("conditions").and_then(|items| items.as_array_mut()))
    {
        append_foreign(ours, existing, &["Accepted", "Programmed"]);
    }
    let Some(existing_listeners) = current.get("listeners").and_then(|items| items.as_array()) else {
        return status;
    };
    let Some(our_listeners) = status.get_mut("listeners").and_then(|items| items.as_array_mut()) else {
        return status;
    };
    for listener in our_listeners {
        let name = listener.get("name").and_then(|value| value.as_str()).unwrap_or("");
        let Some(existing) = existing_listeners.iter().find(|item| item.get("name").and_then(|value| value.as_str()) == Some(name)) else {
            continue;
        };
        let (Some(existing_conditions), Some(our_conditions)) = (
            existing.get("conditions").and_then(|items| items.as_array()),
            listener.get_mut("conditions").and_then(|items| items.as_array_mut()),
        ) else {
            continue;
        };
        append_foreign(our_conditions, existing_conditions, &["Accepted", "ResolvedRefs", "Programmed"]);
    }
    status
}

fn append_foreign(ours: &mut Vec<serde_json::Value>, existing: &[serde_json::Value], owned: &[&str]) {
    for condition in existing {
        let kind = condition.get("type").and_then(|value| value.as_str()).unwrap_or("");
        if !owned.contains(&kind) {
            ours.push(condition.clone());
        }
    }
}

fn keep_foreign_parents(mut status: serde_json::Value, current: Option<&serde_json::Value>, controller: &str) -> serde_json::Value {
    let Some(current) = current else {
        return status;
    };
    let Some(existing) = current.get("parents").and_then(|parents| parents.as_array()) else {
        return status;
    };
    let Some(ours) = status.get_mut("parents").and_then(|parents| parents.as_array_mut()) else {
        return status;
    };
    for parent in existing {
        let name = parent.get("controllerName").and_then(|value| value.as_str()).unwrap_or("");
        if !name.is_empty() && name != controller {
            ours.push(parent.clone());
        }
    }
    status
}

/// Carry `lastTransitionTime` over from `current` for every condition whose status did not
/// change, and return the status to write, or `None` when it equals `current` (so an
/// unchanged reconcile writes nothing and wakes no watcher).
fn status_to_write(mut new: serde_json::Value, current: Option<&serde_json::Value>) -> Option<serde_json::Value> {
    let Some(current) = current else {
        return Some(new);
    };
    keep_times(new.get_mut("conditions"), current.get("conditions"));
    for (list, key) in [("listeners", "name"), ("parents", "parentRef")] {
        let (Some(ours), Some(theirs)) = (new.get_mut(list).and_then(|v| v.as_array_mut()), current.get(list).and_then(|v| v.as_array()))
        else {
            continue;
        };
        for item in ours {
            let id = item.get(key).cloned();
            if let Some(old) = theirs.iter().find(|t| t.get(key).cloned() == id) {
                keep_times(item.get_mut("conditions"), old.get("conditions"));
            }
        }
    }
    (new != *current).then_some(new)
}

fn keep_times(new: Option<&mut serde_json::Value>, old: Option<&serde_json::Value>) {
    let (Some(new), Some(old)) = (new.and_then(|v| v.as_array_mut()), old.and_then(|v| v.as_array())) else {
        return;
    };
    for cond in new {
        let found = old.iter().find(|o| o.get("type") == cond.get("type") && o.get("status") == cond.get("status"));
        if let Some(time) = found.and_then(|o| o.get("lastTransitionTime")) {
            cond["lastTransitionTime"] = time.clone();
        }
    }
}

/// Merge `status` into `name`. Returns 1 when it failed in a way worth retrying, else 0.
async fn patch_status<T>(api: &Api<T>, name: &str, status: &impl serde::Serialize) -> usize
where
    T: kube::Resource + Clone + std::fmt::Debug + serde::de::DeserializeOwned,
{
    let patch = serde_json::json!({ "status": status });
    match api.patch_status(name, &PatchParams::default(), &Patch::Merge(&patch)).await {
        Ok(_) => 0,
        Err(err) => {
            log::warn!("status {name}: {err}");
            usize::from(!matches!(&err, kube::Error::Api(status) if status.code == 404 || status.code == 403))
        }
    }
}

/// ingress-nginx's default, and only safe where nobody but the proxies can connect.
fn believes_everyone(config: Option<&ConfigMap>) -> bool {
    let set = |key: &str| config.and_then(|c| c.data.as_ref()?.get(key)).map(|v| v.trim()).filter(|v| !v.is_empty());
    set("use-forwarded-headers").is_some_and(|v| v.eq_ignore_ascii_case("true")) && set("proxy-real-ip-cidr").is_none()
}

async fn load_configmap(client: &Client, spec: Option<&str>) -> Result<Option<ConfigMap>, anyhow::Error> {
    let Some(spec) = spec else {
        return Ok(None);
    };
    let (ns, name) = split_ref(spec)?;
    let api: Api<ConfigMap> = Api::namespaced(client.clone(), ns);
    match api.get(name).await {
        Ok(obj) => Ok(Some(obj)),
        Err(kube::Error::Api(err)) if err.code == 404 => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn split_ref(spec: &str) -> Result<(&str, &str), anyhow::Error> {
    spec.split_once('/').ok_or_else(|| anyhow::anyhow!("expected namespace/name, got {spec}"))
}

fn service_addresses(svc: &Service) -> Vec<k8s_openapi::api::networking::v1::IngressLoadBalancerIngress> {
    let ingresses = svc.status.as_ref().and_then(|s| s.load_balancer.as_ref()).and_then(|lb| lb.ingress.as_deref());
    publish_addresses(ingresses.unwrap_or_default())
}

/// Returns how many writes failed; one failure does not hold up the others.
async fn update_statuses(
    client: &Client,
    ingresses: &[Ingress],
    cfg: &WatchConfig,
    addresses: &[k8s_openapi::api::networking::v1::IngressLoadBalancerIngress],
) -> usize {
    if addresses.is_empty() {
        return 0;
    }
    let mut failed = 0;
    let status = status_from_addresses(addresses.to_vec());
    for ing in ingresses {
        if !crate::controller::compile::ingress_selected(ing, cfg) || !status_changed(ing.status.as_ref(), addresses) {
            continue;
        }
        let Some(ns) = ing.metadata.namespace.as_deref() else {
            continue;
        };
        let Some(name) = ing.metadata.name.as_deref() else {
            continue;
        };
        let api: Api<Ingress> = Api::namespaced(client.clone(), ns);
        failed += patch_status(&api, name, &status).await;
    }
    failed
}

async fn renew_lease(client: &Client, flags: &Flags) -> Result<bool, anyhow::Error> {
    let api: Api<Lease> = Api::namespaced(client.clone(), &flags.election_namespace);
    let now = k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime(k8s_openapi::jiff::Timestamp::now());
    match api.get(&flags.election_id).await {
        Ok(mut lease) => {
            let holder = lease.spec.as_ref().and_then(|s| s.holder_identity.clone()).unwrap_or_default();
            let renew = lease.spec.as_ref().and_then(|s| s.renew_time.clone());
            let duration = lease.spec.as_ref().and_then(|s| s.lease_duration_seconds).unwrap_or(15) as i64;
            let expired = renew.map(|t| t.0.as_second() + duration < k8s_openapi::jiff::Timestamp::now().as_second()).unwrap_or(true);
            if holder != flags.identity && !expired {
                return Ok(false);
            }
            let spec = lease.spec.get_or_insert_with(Default::default);
            spec.holder_identity = Some(flags.identity.clone());
            spec.lease_duration_seconds = Some(LEASE.as_secs() as i32);
            spec.renew_time = Some(now);
            if spec.acquire_time.is_none() || holder != flags.identity {
                spec.acquire_time = Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime(k8s_openapi::jiff::Timestamp::now()));
            }
            api.replace(&flags.election_id, &PostParams::default(), &lease).await?;
            Ok(true)
        }
        Err(kube::Error::Api(err)) if err.code == 404 => {
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(flags.election_id.clone()),
                    namespace: Some(flags.election_namespace.clone()),
                    ..Default::default()
                },
                spec: Some(k8s_openapi::api::coordination::v1::LeaseSpec {
                    holder_identity: Some(flags.identity.clone()),
                    lease_duration_seconds: Some(LEASE.as_secs() as i32),
                    acquire_time: Some(now.clone()),
                    renew_time: Some(now),
                    ..Default::default()
                }),
            };
            api.create(&PostParams::default(), &lease).await?;
            Ok(true)
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_listener_condition_is_copied_unchanged() {
        let seeded = serde_json::json!({
            "type": "conformance.gateway.networking.k8s.io/StaleCondition",
            "status": "True",
            "reason": "Seeded",
            "message": "keep me",
            "observedGeneration": 3,
            "lastTransitionTime": "2020-01-01T00:00:00Z"
        });
        let current = serde_json::json!({
            "conditions": [
                {"type": "Accepted", "status": "True", "reason": "Accepted"},
                seeded.clone()
            ],
            "listeners": [{
                "name": "http",
                "conditions": [
                    {"type": "Accepted", "status": "True", "reason": "Accepted"},
                    {"type": "ResolvedRefs", "status": "True", "reason": "ResolvedRefs"},
                    seeded.clone()
                ]
            }]
        });
        let fresh = serde_json::json!({
            "conditions": [{"type": "Accepted", "status": "True", "reason": "Accepted", "observedGeneration": 4}],
            "listeners": [{
                "name": "http",
                "conditions": [
                    {"type": "Accepted", "status": "True", "reason": "Accepted", "observedGeneration": 4},
                    {"type": "ResolvedRefs", "status": "True", "reason": "ResolvedRefs", "observedGeneration": 4},
                    {"type": "Programmed", "status": "True", "reason": "Programmed", "observedGeneration": 4}
                ]
            }]
        });
        let merged = keep_foreign_conditions(fresh, Some(&current));
        assert_eq!(merged["conditions"][1], seeded);
        assert_eq!(merged["listeners"][0]["conditions"][3], seeded);
        assert_eq!(merged["listeners"][0]["conditions"][0]["observedGeneration"], 4);
    }
}

#[cfg(test)]
mod status_tests {
    use super::status_to_write;
    use serde_json::json;

    fn cond(kind: &str, status: &str, at: &str) -> serde_json::Value {
        json!({"type": kind, "status": status, "reason": "R", "message": "m", "observedGeneration": 1, "lastTransitionTime": at})
    }

    #[test]
    fn transition_time_is_kept_when_status_is_unchanged() {
        let current = json!({"conditions": [cond("Accepted", "True", "T1")], "listeners": [{"name": "http", "conditions": [cond("Programmed", "True", "T1")]}]});
        let new = json!({"conditions": [cond("Accepted", "True", "T2")], "listeners": [{"name": "http", "conditions": [cond("Programmed", "True", "T2")]}]});
        assert_eq!(status_to_write(new, Some(&current)), None, "nothing changed but the clock: no write");
    }

    #[test]
    fn transition_time_moves_when_status_changes() {
        let current = json!({"conditions": [cond("Accepted", "True", "T1"), cond("Programmed", "True", "T1")]});
        let new = json!({"conditions": [cond("Accepted", "True", "T2"), cond("Programmed", "False", "T2")]});
        let written = status_to_write(new, Some(&current)).expect("Programmed changed");
        assert_eq!(written["conditions"][0]["lastTransitionTime"], "T1");
        assert_eq!(written["conditions"][1]["lastTransitionTime"], "T2");
    }

    #[test]
    fn route_parent_conditions_keep_their_times() {
        let parent = |at: &str| json!({"parentRef": {"name": "gw"}, "controllerName": "c", "conditions": [cond("Accepted", "True", at)]});
        let current = json!({"parents": [parent("T1")]});
        assert_eq!(status_to_write(json!({"parents": [parent("T2")]}), Some(&current)), None);
        assert!(status_to_write(json!({"parents": [parent("T2")]}), None).is_some(), "no current status: write");
    }
}

#[cfg(test)]
mod loop_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    /// A Kubernetes API that fails every write.
    struct FakeApi {
        /// Requests by "METHOD path", without the watches and their own look at the version.
        seen: Mutex<HashMap<String, usize>>,
        /// The objects of each kind (its plural).
        items: Mutex<HashMap<&'static str, serde_json::Value>>,
        /// Kinds that cannot be listed: with an error, or with no answer at all.
        failing: Mutex<HashMap<&'static str, Failure>>,
        /// An event of this kind, for the watches that are open and not cut off.
        events: tokio::sync::broadcast::Sender<&'static str>,
        /// Watches opened so far, and how many of the first ones never hear of anything.
        watches: Mutex<HashMap<String, usize>>,
        cut_off: usize,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Failure {
        Error,
        Silence,
    }

    fn ingress(host: &str) -> serde_json::Value {
        serde_json::json!([{"metadata": {"name": "i", "namespace": "shop"}, "spec": {"ingressClassName": "nginx", "rules": [{
            "host": host, "http": {"paths": [{"path": "/", "pathType": "Prefix",
                "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}}])
    }

    impl FakeApi {
        async fn start(cut_off: usize) -> (Arc<FakeApi>, kube::Config) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let api = Arc::new(FakeApi {
                seen: Default::default(),
                items: Mutex::new(HashMap::from([("ingresses", ingress("a"))])),
                failing: Default::default(),
                events: tokio::sync::broadcast::channel(16).0,
                watches: Default::default(),
                cut_off,
            });
            let accept = Arc::clone(&api);
            tokio::spawn(async move {
                loop {
                    let (sock, _) = listener.accept().await.unwrap();
                    let api = Arc::clone(&accept);
                    tokio::spawn(async move {
                        let mut sock = BufReader::new(sock);
                        while api.answer(&mut sock).await.is_some() {}
                    });
                }
            });
            (api, kube::Config::new(url.parse().unwrap()))
        }

        /// Answer one request; `None` ends the connection.
        async fn answer(&self, sock: &mut BufReader<tokio::net::TcpStream>) -> Option<()> {
            let (mut head, mut length) = (Vec::new(), 0usize);
            loop {
                let mut line = String::new();
                if sock.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return None;
                }
                if line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
                head.push(line);
            }
            let mut body = vec![0; length];
            sock.read_exact(&mut body).await.ok()?;
            let mut request = head[0].split(' ');
            let (method, target) = (request.next().unwrap(), request.next().unwrap());
            let path = target.split('?').next().unwrap();
            let kind = path.rsplit('/').next().unwrap();
            if target.contains("watch=") {
                let mut events = self.events.subscribe();
                let nth = {
                    let mut watches = self.watches.lock().unwrap();
                    let nth = watches.entry(kind.to_string()).or_default();
                    *nth += 1;
                    *nth
                };
                sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n").await.ok()?;
                while let Ok(changed) = events.recv().await {
                    if changed == kind && nth > self.cut_off {
                        let line = "{\"type\":\"MODIFIED\",\"object\":{\"apiVersion\":\"meta.k8s.io/v1\",\"kind\":\"PartialObjectMetadata\",\"metadata\":{\"name\":\"x\"}}}\n";
                        sock.write_all(line.as_bytes()).await.ok()?;
                    }
                }
                return None;
            }
            // The watch's own look at the version asks for one object.
            let version_only = target.contains("limit=1");
            if !version_only {
                *self.seen.lock().unwrap().entry(format!("{method} {path}")).or_default() += 1;
            }
            let failing = self.failing.lock().unwrap().get(kind).copied().filter(|_| !version_only);
            if failing == Some(Failure::Silence) {
                std::future::pending::<()>().await;
            }
            let (code, answer) = if method == "GET" && failing.is_none() {
                let items = self.items.lock().unwrap().get(kind).cloned().unwrap_or(serde_json::json!([]));
                ("200 OK", serde_json::json!({"metadata": {"resourceVersion": "1"}, "items": items}))
            } else {
                (
                    "500 Internal Server Error",
                    serde_json::json!({"kind": "Status", "apiVersion": "v1", "metadata": {},
                    "status": "Failure", "message": "webhook says no", "reason": "InternalError", "code": 500}),
                )
            };
            let answer = answer.to_string();
            let head = format!("HTTP/1.1 {code}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", answer.len());
            sock.write_all((head + &answer).as_bytes()).await.ok()
        }

        fn change(&self, kind: &'static str, items: serde_json::Value) {
            self.items.lock().unwrap().insert(kind, items);
            let _ = self.events.send(kind);
        }

        fn count(&self, kind: &str) -> usize {
            self.seen.lock().unwrap().iter().filter(|(k, _)| k.ends_with(kind)).map(|(_, n)| n).sum()
        }
    }
    fn controller(status_address: Option<&str>) -> Arc<Controller> {
        Arc::new(Controller {
            flags: Flags {
                ingress_class: "nginx".into(),
                controller_class: "hyperbyte.cloud/ingress".into(),
                configmap: None,
                publish_service: None,
                default_ssl_certificate: None,
                watch_ingress_without_class: false,
                election_id: "e".into(),
                election_namespace: "n".into(),
                http_port: 80,
                https_port: 443,
                identity: "me".into(),
                status_address: status_address.map(Into::into),
                gateway: None,
                gateway_mode: GatewayMode::Shared,
                dataplane_image: None,
                config_port: 0,
                config_service: "n/s".into(),
                controller: None,
                controller_token: "/none".into(),
            },
            plan: Arc::new(ArcSwap::from_pointee(Plan::empty())),
            leader: Arc::new(AtomicBool::new(true)),
            ready: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Run the controller until the returned handle is aborted, or the test ends.
    fn run(controller: &Arc<Controller>, config: kube::Config, patience: Patience) -> tokio::task::JoinHandle<()> {
        let controller = Arc::clone(controller);
        tokio::spawn(async move {
            let (_stop, shutdown) = tokio::sync::watch::channel(false);
            controller.run_controller(config, patience, shutdown).await
        })
    }

    async fn soon(what: &str, limit: Duration, done: impl Fn() -> bool) {
        let started = std::time::Instant::now();
        while !done() {
            assert!(started.elapsed() < limit, "{what}: not within {limit:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    const SHORT: Patience = Patience { request: Duration::from_secs(1), watch: Duration::from_secs(2) };

    #[tokio::test]
    async fn routes_are_served_even_when_status_writes_fail() {
        let (api, config) = FakeApi::start(0).await;
        let client = Client::try_from(config).unwrap();
        let controller = controller(Some("192.0.2.1"));
        let changes = Changes::default();
        changes.mark(Kind::Ingress);
        let mut cluster = Cluster::default();
        cluster.refresh(&client, &changes).await.unwrap();
        let result = controller.reconcile(&client, None, &cluster, None).await;
        assert!(result.is_err(), "the caller has to know to retry");
        assert_eq!(api.count("ingresses/i/status"), 1, "{:?}", api.seen.lock().unwrap());
        assert!(controller.plan.load().find_host("a").is_some());
    }

    #[tokio::test]
    async fn only_what_changed_is_listed_again() {
        let (api, config) = FakeApi::start(0).await;
        let controller = controller(None);
        run(&controller, config, PATIENCE);
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(controller.plan.load().find_host("a").is_some());
        let before = (api.count("/secrets"), api.count("/endpointslices"));
        assert!(before.0 >= 1 && before.0 <= 2, "{before:?}");
        api.change("endpointslices", serde_json::json!([]));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(api.count("/secrets"), before.0, "nothing changed, nothing listed");
        assert_eq!(api.count("/endpointslices"), before.1 + 1, "one event, one list");
    }

    /// A connection can die without a word: a node gone, a NAT entry dropped. Such a watch
    /// looks like one of a cluster where nothing happens.
    #[tokio::test]
    async fn a_watch_that_fell_silent_is_opened_again() {
        let (api, config) = FakeApi::start(1).await;
        let controller = controller(None);
        run(&controller, config, SHORT);
        soon("the first config", Duration::from_secs(5), || controller.plan.load().find_host("a").is_some()).await;
        api.change("ingresses", ingress("b"));
        soon("the change", Duration::from_secs(10), || controller.plan.load().find_host("b").is_some()).await;
    }

    /// The same for the request in progress when it happens.
    #[tokio::test]
    async fn a_list_that_gets_no_answer_is_given_up() {
        let (api, config) = FakeApi::start(0).await;
        let controller = controller(None);
        run(&controller, config, SHORT);
        soon("the first config", Duration::from_secs(5), || controller.plan.load().find_host("a").is_some()).await;
        api.failing.lock().unwrap().insert("ingresses", Failure::Silence);
        api.change("ingresses", ingress("b"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        api.failing.lock().unwrap().clear();
        soon("the change", Duration::from_secs(6), || controller.plan.load().find_host("b").is_some()).await;
    }

    /// A webhook that is down, or a permission that is missing, for one kind only.
    #[tokio::test]
    async fn a_kind_that_cannot_be_listed_does_not_hold_up_the_others() {
        let (api, config) = FakeApi::start(0).await;
        let controller = controller(None);
        run(&controller, config, SHORT);
        soon("the first config", Duration::from_secs(5), || controller.plan.load().find_host("a").is_some()).await;
        api.failing.lock().unwrap().insert("httproutes", Failure::Error);
        api.change("httproutes", serde_json::json!([]));
        tokio::time::sleep(Duration::from_millis(500)).await;
        api.change("ingresses", ingress("b"));
        soon("the change", Duration::from_secs(5), || controller.plan.load().find_host("b").is_some()).await;
        // What cannot be read keeps being served as it was.
        api.failing.lock().unwrap().insert("ingresses", Failure::Error);
        api.change("ingresses", ingress("c"));
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(controller.plan.load().find_host("b").is_some());
        api.failing.lock().unwrap().clear();
        soon("the retry", Duration::from_secs(5), || controller.plan.load().find_host("c").is_some()).await;
    }

    /// Starting without a kind would answer 404 for all of it.
    #[tokio::test]
    async fn nothing_is_served_before_every_kind_was_listed_once() {
        let (api, config) = FakeApi::start(0).await;
        api.failing.lock().unwrap().insert("httproutes", Failure::Error);
        let controller = controller(None);
        run(&controller, config, SHORT);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(controller.plan.load().find_host("a").is_none());
        assert!(!controller.ready.load(Ordering::Relaxed), "a rollout has to wait: this pod answers 404 to everyone");
        api.failing.lock().unwrap().clear();
        soon("the first config", Duration::from_secs(5), || controller.plan.load().find_host("a").is_some()).await;
        soon("readiness", Duration::from_secs(1), || controller.ready.load(Ordering::Relaxed)).await;
        // Nor does it stop being ready: what it serves is still good.
        api.failing.lock().unwrap().insert("ingresses", Failure::Error);
        api.change("ingresses", ingress("b"));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(controller.ready.load(Ordering::Relaxed));
    }

    /// Another replica takes over once the lease runs out, so this one has to step down then.
    #[tokio::test]
    async fn a_leader_that_cannot_renew_steps_down() {
        let (_api, config) = FakeApi::start(0).await;
        let controller = controller(None);
        let mut lease = Leadership::default();
        let client = Client::try_from(config).unwrap();
        let now = tokio::time::Instant::now();
        lease.renewed = Some(now);
        assert!(lease.after(&controller, renew_lease(&client, &controller.flags).await, now), "the lease has not run out");
        assert!(!lease.after(&controller, renew_lease(&client, &controller.flags).await, now + LEASE), "it has");
    }
}

#[cfg(test)]
mod external_tests {
    use super::*;

    #[tokio::test]
    async fn external_names_are_looked_up_once_and_keep_their_last_addresses() {
        let names = vec![("s/a".to_string(), "192.0.2.7".to_string()), ("s/b".to_string(), "nowhere.invalid".to_string())];
        let mut external = External::default();
        external.addresses.insert("s/b".into(), vec!["192.0.2.8".parse().unwrap()]);
        external.addresses.insert("s/gone".into(), vec!["192.0.2.9".parse().unwrap()]);
        external.look_up(names.clone());
        let found = external.found.recv().await.unwrap();
        assert!(external.take(found), "s/a is new");
        let addresses: Vec<String> = external.addresses.iter().map(|(id, ips)| format!("{id} {ips:?}")).collect();
        assert_eq!(addresses, ["s/a [192.0.2.7]", "s/b [192.0.2.8]"], "a failed name keeps its addresses, an unused one is dropped");
        external.look_up(names.clone());
        assert!(!external.running, "just looked up");
        external.look_up(names[..1].to_vec());
        assert!(external.running, "other names");
        let found = external.found.recv().await.unwrap();
        assert!(!external.take(found), "nothing changed, so nothing to compile");
        external.look_up(names.clone());
        external.look_up(names[1..].to_vec());
        let found = external.found.recv().await.unwrap();
        assert!(external.take(found), "names changed while they were looked up: look again");
    }

    #[tokio::test]
    async fn external_names_cannot_lead_into_the_gateway() {
        for name in ["localhost", "127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "::ffff:127.0.0.1", "fe80::1", "fd00:ec2::254"] {
            assert_eq!(resolve(name).await, Ok(Vec::new()), "{name}");
        }
        for name in ["10.0.0.1", "192.0.2.1", "2001:db8::1", "fd00::1"] {
            assert_eq!(resolve(name).await.unwrap().len(), 1, "{name}");
        }
    }
}
