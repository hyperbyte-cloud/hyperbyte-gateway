//! One data plane per Gateway, the way Istio and NGINX Gateway Fabric provision them:
//! a Deployment, Service and ServiceAccount in the Gateway's namespace named
//! `<gateway>-<class>`, owned by the Gateway, labelled with
//! `gateway.networking.k8s.io/gateway-name`, carrying `spec.infrastructure` labels and
//! annotations.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, ContainerPort, EmptyDirVolumeSource, EnvVar, ExecAction, HTTPGetAction, Lifecycle, LifecycleHandler, PodSpec,
    PodTemplateSpec, Probe, ProjectedVolumeSource, SecurityContext, Service, ServiceAccount, ServiceAccountTokenProjection, ServicePort,
    ServiceSpec, Volume, VolumeMount, VolumeProjection,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta, OwnerReference};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::controller::gateway::Gateway;
use crate::controller::push;

pub const GATEWAY_NAME_LABEL: &str = "gateway.networking.k8s.io/gateway-name";
pub const GATEWAY_NAMESPACE_LABEL: &str = "gateway.networking.k8s.io/gateway-namespace";
const APP_LABEL: &str = "app.kubernetes.io/name";
const APP: &str = "hyperbyte-gateway-dataplane";

pub struct DataPlane {
    pub service_account: ServiceAccount,
    pub deployment: Deployment,
    pub service: Service,
}

/// The ports one data plane serves: at most one HTTP and one HTTPS port. Listeners on any
/// other port are `unavailable` (listener condition `Accepted=False`, `PortUnavailable`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerPorts {
    pub http: Option<u16>,
    pub https: Option<u16>,
    pub unavailable: Vec<String>,
}

fn fnv32(text: &str) -> u32 {
    text.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193))
}

/// DNS-1123 names are at most 63 characters; longer ones keep a stable hash suffix.
fn dns_name(full: String) -> String {
    if full.len() <= 63 {
        return full;
    }
    format!("{}-{:08x}", full[..54].trim_end_matches('-'), fnv32(&full))
}

/// Label values are at most 63 characters; Gateway names may be 253. Longer names keep a
/// stable hash suffix, as object names do.
pub fn label_value(text: &str) -> String {
    dns_name(text.to_string())
}

pub fn dataplane_name(gw_name: &str, class_name: &str) -> String {
    dns_name(format!("{gw_name}-{class_name}"))
}

/// The `namespace/serviceaccount` a Gateway's data plane authenticates as on the config
/// channel. The controller serves that Gateway's snapshot to this identity only.
pub fn dataplane_identity(gw: &Gateway, class_name: &str) -> String {
    format!(
        "{}/{}",
        gw.metadata.namespace.clone().unwrap_or_else(|| "default".into()),
        dataplane_name(gw.metadata.name.as_deref().unwrap_or_default(), class_name)
    )
}

/// How data planes reach the controller's config channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerEndpoint {
    /// `host:port`; the host is also the name the server certificate carries.
    pub address: String,
    /// The controller CA certificate (PEM).
    pub ca_pem: String,
}

/// The Gateways to provision: those of classes owned by `controller_name` that are not
/// being deleted. Re-applying objects for a deleting Gateway would fight the garbage
/// collector and the namespace controller.
pub fn gateways_to_provision<'a>(
    classes: &[crate::controller::gateway::GatewayClass],
    gateways: &'a [Gateway],
    controller_name: &str,
) -> Vec<&'a Gateway> {
    let ours: Vec<&str> =
        classes.iter().filter(|c| c.spec.controller_name == controller_name).filter_map(|c| c.metadata.name.as_deref()).collect();
    gateways
        .iter()
        .filter(|g| g.metadata.deletion_timestamp.is_none() && ours.contains(&g.spec.gateway_class_name.as_str()))
        // A Gateway with no HTTP or HTTPS listener has nothing for a data plane to serve.
        .filter(|g| {
            let ports = listener_ports(g);
            ports.http.is_some() || ports.https.is_some()
        })
        .collect()
}

pub fn listener_ports(gw: &Gateway) -> ListenerPorts {
    let mut out = ListenerPorts::default();
    for l in &gw.spec.listeners {
        let port = u16::try_from(l.port).unwrap_or(0);
        let slot = match l.protocol.as_str() {
            "HTTP" => &mut out.http,
            "HTTPS" => &mut out.https,
            _ => continue,
        };
        match *slot {
            None => *slot = Some(port),
            Some(have) if have == port => {}
            Some(_) => out.unavailable.push(l.name.clone()),
        }
    }
    out
}

/// A stable hash of everything a data plane applies, to skip unchanged re-applies.
pub fn fingerprint(dp: &DataPlane) -> u64 {
    let text = serde_json::json!([dp.service_account, dp.deployment, dp.service]).to_string();
    text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

/// What was last applied per Gateway. Entries expire so drift (a Deployment deleted by
/// hand) is repaired within a minute without re-applying on every reconcile.
#[derive(Default)]
pub struct AppliedCache {
    seen: std::sync::Mutex<std::collections::HashMap<String, (u64, std::time::Instant)>>,
}

const REAPPLY_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

impl AppliedCache {
    /// True when `key` must be applied now; records the apply.
    pub fn needs_apply(&self, key: &str, fingerprint: u64, now: std::time::Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        match seen.get(key) {
            Some((fp, at)) if *fp == fingerprint && now.duration_since(*at) < REAPPLY_AFTER => false,
            _ => {
                seen.insert(key.to_string(), (fingerprint, now));
                true
            }
        }
    }

    /// Drop `key` so the next reconcile applies it again (after a failed apply).
    pub fn forget(&self, key: &str) {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    }

    /// Drop every Gateway not in `live` (keys are `namespace/name`), so deleted Gateways
    /// do not stay cached and a recreated one is applied at once.
    pub fn retain_keys(&self, live: &std::collections::HashSet<String>) {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).retain(|key, _| live.contains(key));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

pub fn dataplane_objects(gw: &Gateway, class_name: &str, image: &str, ports: &ListenerPorts, controller: &ControllerEndpoint) -> DataPlane {
    let gw_name = gw.metadata.name.clone().unwrap_or_default();
    let namespace = gw.metadata.namespace.clone().unwrap_or_else(|| "default".into());
    let name = dataplane_name(&gw_name, class_name);
    let infra = gw.spec.infrastructure.clone().unwrap_or_default();

    let selector: BTreeMap<String, String> =
        [(GATEWAY_NAME_LABEL.to_string(), label_value(&gw_name)), (APP_LABEL.to_string(), APP.to_string())].into();
    let mut labels = infra.labels.clone();
    labels.extend(selector.clone());
    let annotations = (!infra.annotations.is_empty()).then(|| infra.annotations.clone());
    let owner = OwnerReference {
        api_version: "gateway.networking.k8s.io/v1".into(),
        kind: "Gateway".into(),
        name: gw_name.clone(),
        uid: gw.metadata.uid.clone().unwrap_or_default(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    };
    let meta = || ObjectMeta {
        name: Some(name.clone()),
        namespace: Some(namespace.clone()),
        labels: Some(labels.clone()),
        annotations: annotations.clone(),
        owner_references: Some(vec![owner.clone()]),
        ..ObjectMeta::default()
    };

    let mut args = vec![
        format!("--gateway={namespace}/{gw_name}"),
        format!("--controller={}", controller.address),
        "--healthz-port=10254".to_string(),
    ];
    args.push(format!("--http-port={}", ports.http.unwrap_or(80)));
    args.push(format!("--https-port={}", ports.https.unwrap_or(443)));
    let mut container_ports = vec![ContainerPort { name: Some("health".into()), container_port: 10254, ..ContainerPort::default() }];
    let mut service_ports = Vec::new();
    for (port_name, port) in [("http", ports.http), ("https", ports.https)] {
        if let Some(port) = port {
            container_ports.push(ContainerPort {
                name: Some(port_name.into()),
                container_port: i32::from(port),
                ..ContainerPort::default()
            });
            service_ports.push(ServicePort {
                name: Some(port_name.into()),
                port: i32::from(port),
                target_port: Some(IntOrString::Int(i32::from(port))),
                ..ServicePort::default()
            });
        }
    }
    let probe = |path: &str| Probe {
        http_get: Some(HTTPGetAction { path: Some(path.into()), port: IntOrString::String("health".into()), ..HTTPGetAction::default() }),
        ..Probe::default()
    };
    let empty = |n: &str| Volume { name: n.into(), empty_dir: Some(EmptyDirVolumeSource::default()), ..Volume::default() };
    // A token for the config channel only: its audience is not the API server's, and the
    // pod gets no API token at all.
    let token = Volume {
        name: "controller-token".into(),
        projected: Some(ProjectedVolumeSource {
            sources: Some(vec![VolumeProjection {
                service_account_token: Some(ServiceAccountTokenProjection {
                    audience: Some(push::AUDIENCE.into()),
                    expiration_seconds: Some(3600),
                    path: "token".into(),
                    ..ServiceAccountTokenProjection::default()
                }),
                ..VolumeProjection::default()
            }]),
            ..ProjectedVolumeSource::default()
        }),
        ..Volume::default()
    };
    let token_dir = std::path::Path::new(push::TOKEN_PATH).parent().map(|p| p.display().to_string()).unwrap_or_default();
    let mount = |n: &str, path: &str| VolumeMount { name: n.into(), mount_path: path.into(), ..VolumeMount::default() };

    let deployment = Deployment {
        metadata: meta(),
        spec: DeploymentSpec {
            replicas: Some(2),
            selector: LabelSelector { match_labels: Some(selector.clone()), ..LabelSelector::default() },
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta { labels: Some(labels.clone()), annotations: annotations.clone(), ..ObjectMeta::default() }),
                spec: Some(PodSpec {
                    service_account_name: Some(name.clone()),
                    automount_service_account_token: Some(false),
                    volumes: Some(vec![empty("tmp"), empty("run"), token]),
                    containers: vec![Container {
                        name: "dataplane".into(),
                        image: Some(image.into()),
                        args: Some(args),
                        ports: Some(container_ports),
                        // Ready once the controller's config arrived; alive regardless, so an
                        // unreachable controller does not restart serving pods.
                        readiness_probe: Some(probe("/readyz")),
                        liveness_probe: Some(probe("/healthz")),
                        // Keep serving while Kubernetes removes the endpoint, as ingress-nginx's
                        // wait-shutdown does; SIGTERM comes after.
                        lifecycle: Some(Lifecycle {
                            pre_stop: Some(LifecycleHandler {
                                exec: Some(ExecAction { command: Some(vec!["sleep".into(), "5".into()]) }),
                                ..LifecycleHandler::default()
                            }),
                            ..Lifecycle::default()
                        }),
                        env: Some(vec![EnvVar { name: push::CA_ENV.into(), value: Some(controller.ca_pem.clone()), ..EnvVar::default() }]),
                        volume_mounts: Some(vec![
                            mount("tmp", "/tmp"),
                            mount("run", "/run/hyperbyte-gateway"),
                            VolumeMount { read_only: Some(true), ..mount("controller-token", &token_dir) },
                        ]),
                        security_context: Some(SecurityContext {
                            allow_privilege_escalation: Some(false),
                            read_only_root_filesystem: Some(true),
                            capabilities: Some(Capabilities { drop: Some(vec!["ALL".into()]), add: Some(vec!["NET_BIND_SERVICE".into()]) }),
                            ..SecurityContext::default()
                        }),
                        ..Container::default()
                    }],
                    ..PodSpec::default()
                }),
            },
            ..DeploymentSpec::default()
        },
        ..Deployment::default()
    };
    let service = Service {
        metadata: meta(),
        spec: Some(ServiceSpec {
            type_: Some("LoadBalancer".into()),
            selector: Some(selector),
            ports: Some(service_ports),
            ..ServiceSpec::default()
        }),
        ..Service::default()
    };
    DataPlane { service_account: ServiceAccount { metadata: meta(), ..ServiceAccount::default() }, deployment, service }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_deleted_gateway_is_forgotten() {
        let cache = AppliedCache::default();
        let t0 = std::time::Instant::now();
        assert!(cache.needs_apply("shop/web", 1, t0));
        cache.retain_keys(&std::collections::HashSet::new());
        assert_eq!(cache.len(), 0);
        assert!(cache.needs_apply("shop/web", 1, t0 + std::time::Duration::from_secs(1)), "recreated Gateway is applied at once");
    }

    use super::*;
    use crate::controller::gateway::Gateway;

    fn gateway(ns: &str, name: &str, listeners: serde_json::Value, infra: Option<serde_json::Value>) -> Gateway {
        let mut spec = serde_json::json!({"gatewayClassName": "hyperbyte", "listeners": listeners});
        if let Some(i) = infra {
            spec["infrastructure"] = i;
        }
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": name, "namespace": ns, "uid": "gw-uid"},
            "spec": spec
        }))
        .unwrap()
    }

    fn http_https() -> serde_json::Value {
        serde_json::json!([
            {"name": "http", "port": 80, "protocol": "HTTP"},
            {"name": "https", "port": 443, "protocol": "HTTPS"}
        ])
    }

    fn controller() -> ControllerEndpoint {
        ControllerEndpoint { address: "hyperbyte-gateway-config.hyperbyte-gateway.svc:18000".into(), ca_pem: "CA-PEM".into() }
    }

    fn objects(gw: &Gateway) -> DataPlane {
        dataplane_objects(gw, "hyperbyte", "img:1", &listener_ports(gw), &controller())
    }

    #[test]
    fn data_planes_have_no_api_credentials_and_dial_the_controller() {
        let dp = objects(&gateway("shop", "web", http_https(), None));
        let pod = dp.deployment.spec.template.spec.as_ref().unwrap();
        assert_eq!(pod.automount_service_account_token, Some(false), "no Kubernetes API token in the pod");
        let volume = pod.volumes.as_ref().unwrap().iter().find(|v| v.name == "controller-token").expect("token volume");
        let source = volume.projected.as_ref().unwrap().sources.as_ref().unwrap()[0].service_account_token.clone().unwrap();
        assert_eq!(source.audience.as_deref(), Some(crate::controller::push::AUDIENCE), "the token is useless against the API server");
        assert_eq!(source.path, "token");
        assert_eq!(source.expiration_seconds, Some(3600));
        let c = &pod.containers[0];
        let mount = c.volume_mounts.as_ref().unwrap().iter().find(|m| m.name == "controller-token").unwrap();
        assert_eq!(format!("{}/token", mount.mount_path), crate::controller::push::TOKEN_PATH);
        assert_eq!(mount.read_only, Some(true));
        let env = c.env.as_ref().unwrap().iter().find(|e| e.name == crate::controller::push::CA_ENV).unwrap();
        assert_eq!(env.value.as_deref(), Some("CA-PEM"));
        assert!(c.args.as_ref().unwrap().contains(&"--controller=hyperbyte-gateway-config.hyperbyte-gateway.svc:18000".to_string()));
        let path = |p: &Option<k8s_openapi::api::core::v1::Probe>| p.as_ref().unwrap().http_get.as_ref().unwrap().path.clone().unwrap();
        assert_eq!(path(&c.readiness_probe), "/readyz", "traffic only after the first config");
        let pre_stop = c.lifecycle.as_ref().and_then(|l| l.pre_stop.as_ref()).and_then(|h| h.exec.as_ref()).and_then(|e| e.command.clone());
        assert_eq!(pre_stop, Some(vec!["sleep".to_string(), "5".to_string()]), "keep serving while the endpoint removal propagates");
        assert_eq!(path(&c.liveness_probe), "/healthz");
    }

    #[test]
    fn the_snapshot_identity_is_the_data_planes_service_account() {
        let gw = gateway("shop", "web", http_https(), None);
        let dp = objects(&gw);
        let sa = &dp.service_account.metadata;
        assert_eq!(dataplane_identity(&gw, "hyperbyte"), format!("{}/{}", sa.namespace.clone().unwrap(), sa.name.clone().unwrap()));
    }

    #[test]
    fn dataplane_objects_are_owned_by_the_gateway() {
        let dp = objects(&gateway("shop", "web", http_https(), None));
        for meta in [&dp.service_account.metadata, &dp.deployment.metadata, &dp.service.metadata] {
            assert_eq!(meta.name.as_deref(), Some("web-hyperbyte"));
            assert_eq!(meta.namespace.as_deref(), Some("shop"));
            let owner = &meta.owner_references.as_ref().unwrap()[0];
            assert_eq!((owner.kind.as_str(), owner.name.as_str(), owner.uid.as_str()), ("Gateway", "web", "gw-uid"));
            assert_eq!(owner.api_version, "gateway.networking.k8s.io/v1");
            assert_eq!((owner.controller, owner.block_owner_deletion), (Some(true), Some(true)));
            assert_eq!(meta.labels.as_ref().unwrap()["gateway.networking.k8s.io/gateway-name"], "web");
        }
        let pod = dp.deployment.spec.template.spec.as_ref().unwrap();
        assert_eq!(pod.service_account_name.as_deref(), Some("web-hyperbyte"));
        let args = pod.containers[0].args.clone().unwrap();
        assert!(args.contains(&"--gateway=shop/web".to_string()), "{args:?}");
        assert_eq!(dp.deployment.spec.replicas, Some(2));
    }

    #[test]
    fn dataplane_names_are_unique_and_dns_safe() {
        assert_eq!(dataplane_name("web", "hyperbyte"), "web-hyperbyte");
        let long = "g".repeat(70);
        let name = dataplane_name(&long, "hyperbyte");
        assert!(name.len() <= 63, "{} chars", name.len());
        assert_eq!(name, dataplane_name(&long, "hyperbyte"), "stable");
        assert_ne!(name, dataplane_name(&"g".repeat(71), "hyperbyte"), "distinct long names stay distinct");
    }

    #[test]
    fn infrastructure_labels_and_annotations_propagate() {
        let infra = serde_json::json!({"labels": {"team": "shop"}, "annotations": {"cost-center": "42"}});
        let dp = objects(&gateway("shop", "web", http_https(), Some(infra)));
        let pod_meta = dp.deployment.spec.template.metadata.clone().unwrap();
        for meta in [&dp.service_account.metadata, &dp.deployment.metadata, &dp.service.metadata, &pod_meta] {
            assert_eq!(meta.labels.as_ref().unwrap()["team"], "shop");
            assert_eq!(meta.annotations.as_ref().unwrap()["cost-center"], "42");
        }
    }

    #[test]
    fn service_ports_follow_listeners() {
        let dp = objects(&gateway("shop", "web", http_https(), None));
        let svc = dp.service.spec.as_ref().unwrap();
        assert_eq!(svc.type_.as_deref(), Some("LoadBalancer"));
        let ports: Vec<(String, i32)> = svc.ports.as_ref().unwrap().iter().map(|p| (p.name.clone().unwrap(), p.port)).collect();
        assert_eq!(ports, vec![("http".to_string(), 80), ("https".to_string(), 443)]);
        assert_eq!(svc.selector.as_ref().unwrap()["gateway.networking.k8s.io/gateway-name"], "web");
        let only_http = objects(&gateway("shop", "web", serde_json::json!([{"name": "h", "port": 8080, "protocol": "HTTP"}]), None));
        let ports: Vec<i32> = only_http.service.spec.unwrap().ports.unwrap().iter().map(|p| p.port).collect();
        assert_eq!(ports, vec![8080]);
    }

    #[test]
    fn deleting_gateways_and_other_classes_are_not_provisioned() {
        let ours: crate::controller::gateway::GatewayClass = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "hyperbyte"}, "spec": {"controllerName": "hyperbyte.cloud/ingress"}
        }))
        .unwrap();
        let live = gateway("shop", "live", http_https(), None);
        let mut leaving = gateway("shop", "leaving", http_https(), None);
        leaving.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(k8s_openapi::jiff::Timestamp::now()));
        let mut foreign = gateway("shop", "foreign", http_https(), None);
        foreign.spec.gateway_class_name = "istio".into();
        let all = [live, leaving, foreign];
        let picked: Vec<&str> = gateways_to_provision(std::slice::from_ref(&ours), &all, "hyperbyte.cloud/ingress")
            .iter()
            .map(|g| g.metadata.name.as_deref().unwrap())
            .collect();
        assert_eq!(picked, vec!["live"]);
    }

    #[test]
    fn gateways_without_http_listeners_are_not_provisioned() {
        let ours: crate::controller::gateway::GatewayClass = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "hyperbyte"}, "spec": {"controllerName": "hyperbyte.cloud/ingress"}
        }))
        .unwrap();
        let tcp_only = gateway("shop", "tcp", serde_json::json!([{"name": "t", "port": 9000, "protocol": "TCP"}]), None);
        assert!(gateways_to_provision(std::slice::from_ref(&ours), std::slice::from_ref(&tcp_only), "hyperbyte.cloud/ingress").is_empty());
    }

    #[test]
    fn long_gateway_names_make_valid_label_values() {
        let long = format!("gateway-name-maximum-length-{}", "a".repeat(225));
        let dp = objects(&gateway("shop", &long, http_https(), None));
        let valid = regex::Regex::new(r"^([A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?)?$").unwrap();
        for meta in [&dp.deployment.metadata, &dp.service.metadata, &dp.service_account.metadata] {
            for (key, value) in meta.labels.as_ref().unwrap() {
                assert!(value.len() <= 63 && valid.is_match(value), "{key}={value} ({} chars)", value.len());
            }
            assert!(meta.name.as_ref().unwrap().len() <= 63);
        }
        let selector = dp.service.spec.as_ref().unwrap().selector.clone().unwrap();
        assert_eq!(selector[GATEWAY_NAME_LABEL], dp.deployment.metadata.labels.as_ref().unwrap()[GATEWAY_NAME_LABEL]);
        assert_ne!(label_value(&long), label_value(&format!("{long}b")), "distinct names stay distinct");
    }

    #[test]
    fn unchanged_data_planes_are_not_reapplied_until_the_entry_expires() {
        let gw = gateway("shop", "web", http_https(), None);
        let cache = AppliedCache::default();
        let t0 = std::time::Instant::now();
        let fp = fingerprint(&objects(&gw));
        assert!(cache.needs_apply("shop/web", fp, t0), "first time");
        assert!(!cache.needs_apply("shop/web", fp, t0 + std::time::Duration::from_secs(10)), "unchanged");
        let changed = fingerprint(&dataplane_objects(&gw, "hyperbyte", "img:2", &listener_ports(&gw), &controller()));
        assert_ne!(fp, changed);
        let rotated = ControllerEndpoint { ca_pem: "NEW-CA".into(), ..controller() };
        assert_ne!(
            fp,
            fingerprint(&dataplane_objects(&gw, "hyperbyte", "img:1", &listener_ports(&gw), &rotated)),
            "a new CA rolls the data plane"
        );
        assert!(cache.needs_apply("shop/web", changed, t0 + std::time::Duration::from_secs(11)), "image changed");
        assert!(
            cache.needs_apply("shop/web", changed, t0 + std::time::Duration::from_secs(80)),
            "re-applied after the entry expires, to repair drift"
        );
        cache.forget("shop/web");
        assert!(cache.needs_apply("shop/web", changed, t0 + std::time::Duration::from_secs(81)), "forgotten after a failed apply");
    }

    #[test]
    fn extra_listener_ports_are_port_unavailable() {
        let gw = gateway(
            "shop",
            "web",
            serde_json::json!([
                {"name": "a", "port": 80, "protocol": "HTTP"},
                {"name": "b", "port": 80, "protocol": "HTTP"},
                {"name": "c", "port": 8080, "protocol": "HTTP"},
                {"name": "d", "port": 443, "protocol": "HTTPS"}
            ]),
            None,
        );
        let ports = listener_ports(&gw);
        assert_eq!((ports.http, ports.https), (Some(80), Some(443)));
        assert_eq!(ports.unavailable, vec!["c".to_string()], "same-port listeners share it; a second HTTP port does not fit");
    }
}
