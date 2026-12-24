//! The Helm chart: its defaults are deploy/install.yaml, and its values reach every
//! reference. Needs `helm` on PATH (CI installs it); skipped with a notice otherwise.

use std::process::Command;

use serde::Deserialize;
use serde_json::Value;

const CHART: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../charts/hyperbyte-gateway");

fn helm() -> bool {
    let ok = Command::new("helm").arg("version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("helm not found: skipping chart tests");
    }
    ok
}

/// `helm template` with release `name` in `namespace` and `--set` values.
fn render(name: &str, namespace: &str, set: &[&str]) -> Vec<Value> {
    let mut cmd = Command::new("helm");
    cmd.args(["template", name, CHART, "--namespace", namespace]);
    for s in set {
        cmd.args(["--set", s]);
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "helm template: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    serde_yaml::Deserializer::from_str(&text).map(|d| Value::deserialize(d).unwrap()).filter(|v| !v.is_null()).collect()
}

fn find<'a>(docs: &'a [Value], kind: &str, name: &str) -> Option<&'a Value> {
    docs.iter().find(|d| d["kind"] == kind && d["metadata"]["name"] == name)
}

fn args(docs: &[Value], deployment: &str) -> Vec<String> {
    find(docs, "Deployment", deployment).expect("deployment")["spec"]["template"]["spec"]["containers"][0]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn install_yaml_is_the_charts_default_render() {
    if !helm() {
        return;
    }
    let out = Command::new("bash").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/render-install.sh")).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let committed = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/install.yaml")).unwrap();
    // Helm 3 and 4 differ only in the blank lines between documents.
    let content = |text: &str| text.lines().filter(|l| !l.trim().is_empty()).collect::<Vec<_>>().join("\n");
    assert!(
        content(&String::from_utf8(out.stdout).unwrap()) == content(&committed),
        "deploy/install.yaml is out of date: run deploy/render-install.sh > deploy/install.yaml"
    );
}

#[test]
fn release_name_and_namespace_reach_every_reference() {
    if !helm() {
        return;
    }
    let docs = render("edge", "ingress", &[]);
    let name = "edge-hyperbyte-gateway";
    let a = args(&docs, name);
    for want in [
        "--election-id=edge-hyperbyte-gateway",
        "--election-namespace=ingress",
        "--publish-service=ingress/edge-hyperbyte-gateway",
        "--config-service=ingress/edge-hyperbyte-gateway-config",
    ] {
        assert!(a.iter().any(|x| x == want), "missing {want} in {a:?}");
    }
    assert_eq!(find(&docs, "Role", name).unwrap()["metadata"]["namespace"], "ingress");
    assert_eq!(find(&docs, "ClusterRoleBinding", name).unwrap()["subjects"][0]["namespace"], "ingress");
    assert!(find(&docs, "Service", "edge-hyperbyte-gateway-config").is_some());
    let deploy = find(&docs, "Deployment", name).unwrap();
    for (k, v) in find(&docs, "Service", name).unwrap()["spec"]["selector"].as_object().unwrap() {
        assert_eq!(&deploy["spec"]["template"]["metadata"]["labels"][k], v, "Service selects the pods");
    }
}

#[test]
fn an_existing_ingress_class_can_be_served_without_creating_one() {
    if !helm() {
        return;
    }
    let docs = render("hyperbyte-gateway", "hyperbyte-gateway", &["ingressClass.name=traefik", "ingressClass.create=false"]);
    assert!(docs.iter().all(|d| d["kind"] != "IngressClass"), "no IngressClass object");
    assert!(args(&docs, "hyperbyte-gateway").contains(&"--ingress-class=traefik".to_string()));
    let default = render("hyperbyte-gateway", "hyperbyte-gateway", &["ingressClass.default=true"]);
    assert_eq!(
        find(&default, "IngressClass", "nginx").unwrap()["metadata"]["annotations"]["ingressclass.kubernetes.io/is-default-class"],
        "true"
    );
}

#[test]
fn values_reach_the_manifests() {
    if !helm() {
        return;
    }
    let docs = render(
        "hyperbyte-gateway",
        "hyperbyte-gateway",
        &[
            "config.proxy-body-size=0",
            "service.externalTrafficPolicy=Local",
            "image.tag=9.9.9",
            "metrics.service.enabled=true",
            "metrics.serviceMonitor.enabled=true",
            "podDisruptionBudget.enabled=true",
            "replicaCount=2",
            "httpsEngine=pingora",
        ],
    );
    let cm = find(&docs, "ConfigMap", "hyperbyte-gateway").expect("ConfigMap from config");
    assert_eq!(cm["data"]["proxy-body-size"], "0");
    let a = args(&docs, "hyperbyte-gateway");
    for want in [
        "--configmap=hyperbyte-gateway/hyperbyte-gateway",
        "--dataplane-image=ghcr.io/hyperbyte-cloud/hyperbyte-gateway:9.9.9",
        "--https-engine=pingora",
    ] {
        assert!(a.iter().any(|x| x == want), "missing {want} in {a:?}");
    }
    let deploy = find(&docs, "Deployment", "hyperbyte-gateway").unwrap();
    assert_eq!(deploy["spec"]["replicas"], 2);
    assert_eq!(deploy["spec"]["template"]["spec"]["containers"][0]["image"], "ghcr.io/hyperbyte-cloud/hyperbyte-gateway:9.9.9");
    assert_eq!(find(&docs, "Service", "hyperbyte-gateway").unwrap()["spec"]["externalTrafficPolicy"], "Local");
    assert!(find(&docs, "Service", "hyperbyte-gateway-metrics").is_some());
    assert!(find(&docs, "ServiceMonitor", "hyperbyte-gateway").is_some());
    assert!(find(&docs, "PodDisruptionBudget", "hyperbyte-gateway").is_some());
}

#[test]
fn monitoring_objects_carry_the_dashboard_and_keep_our_labels() {
    if !helm() {
        return;
    }
    let docs = render(
        NAME,
        NAME,
        &[
            "metrics.service.enabled=true",
            "metrics.serviceMonitor.enabled=true",
            "metrics.podMonitor.enabled=true",
            "metrics.dashboard.enabled=true",
            "metrics.dashboard.namespace=monitoring",
        ],
    );
    let monitor = find(&docs, "ServiceMonitor", NAME).unwrap();
    assert_eq!(monitor["spec"]["endpoints"][0]["honorLabels"], true);
    let pods = find(&docs, "PodMonitor", "hyperbyte-gateway-dataplanes").unwrap();
    assert_eq!(pods["spec"]["podMetricsEndpoints"][0]["honorLabels"], true);
    assert_eq!(pods["spec"]["podMetricsEndpoints"][0]["port"], "health");
    let map = find(&docs, "ConfigMap", "hyperbyte-gateway-dashboard").unwrap();
    assert_eq!(map["metadata"]["namespace"], "monitoring");
    assert_eq!(map["metadata"]["labels"]["grafana_dashboard"], "1");
    let served: serde_json::Value = serde_json::from_str(map["data"]["hyperbyte-gateway.json"].as_str().unwrap()).unwrap();
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../charts/hyperbyte-gateway/dashboards/hyperbyte-gateway.json");
    let source: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    assert_eq!(served, source, "Helm must not touch the dashboard's own {{{{braces}}}}");
}

/// Every metric the dashboard asks for is one the gateway exports.
#[test]
fn the_dashboard_only_uses_metrics_that_exist() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../charts/hyperbyte-gateway/dashboards/hyperbyte-gateway.json");
    let dashboard = std::fs::read_to_string(file).unwrap();
    let exported = hyperbyte_gateway::metrics::encode(&hyperbyte_gateway::plan::Plan::empty());
    let names = regex::Regex::new(r"\b(?:nginx_ingress_controller|hyperbyte_gateway|process)_[a-z0-9_]+").unwrap();
    let mut used = std::collections::BTreeSet::new();
    for found in names.find_iter(&dashboard) {
        used.insert(found.as_str().trim_end_matches("_bucket"));
    }
    assert!(used.len() >= 15, "{used:?}");
    for name in used {
        assert!(exported.contains(&format!("# TYPE {name} ")), "{name} is not exported");
    }
}

/// `helm template` that is expected to fail; returns its error output.
fn render_err(set: &[&str]) -> String {
    let mut cmd = Command::new("helm");
    cmd.args(["template", "hyperbyte-gateway", CHART, "--namespace", "hyperbyte-gateway"]);
    for s in set {
        cmd.args(["--set", s]);
    }
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "{set:?} should be rejected");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn container(docs: &[Value], deployment: &str) -> Value {
    find(docs, "Deployment", deployment).unwrap()["spec"]["template"]["spec"]["containers"][0].clone()
}

fn pod_spec(docs: &[Value], deployment: &str) -> Value {
    find(docs, "Deployment", deployment).unwrap()["spec"]["template"]["spec"].clone()
}

const NAME: &str = "hyperbyte-gateway";

#[test]
fn every_controller_flag_value_reaches_the_args() {
    if !helm() {
        return;
    }
    let cases: &[(&str, &str)] = &[
        ("threads=4", "--threads=4"),
        ("statusAddress=10.0.0.9", "--status-address=10.0.0.9"),
        ("defaultSSLCertificate=certs/default", "--default-ssl-certificate=certs/default"),
        ("watchIngressWithoutClass=true", "--watch-ingress-without-class=true"),
        ("gatewayMode=shared", "--gateway-mode=shared"),
        ("httpEngine=pingora", "--http-engine=pingora"),
        ("controllerName=example.com/ingress", "--controller-class=example.com/ingress"),
        ("dataplane.image=registry.example/dp:1", "--dataplane-image=registry.example/dp:1"),
        ("publishService.pathOverride=edge/lb", "--publish-service=edge/lb"),
        ("extraArgs[0]=--foo=bar", "--foo=bar"),
    ];
    for (set, want) in cases {
        let a = args(&render(NAME, NAME, &[set]), NAME);
        assert!(a.iter().any(|x| x == want), "{set}: missing {want} in {a:?}");
    }
    // Defaults leave optional flags out entirely.
    let a = args(&render(NAME, NAME, &[]), NAME);
    for absent in [
        "--threads",
        "--status-address",
        "--default-ssl-certificate",
        "--gateway-mode",
        "--http-engine",
        "--https-engine",
        "--configmap",
        "--watch-ingress-without-class",
    ] {
        assert!(!a.iter().any(|x| x.starts_with(absent)), "{absent} is not set by default: {a:?}");
    }
    let off = args(&render(NAME, NAME, &["publishService.enabled=false"]), NAME);
    assert!(!off.iter().any(|x| x.starts_with("--publish-service")), "{off:?}");
}

#[test]
fn pod_level_values_reach_the_pod() {
    if !helm() {
        return;
    }
    let docs = render(
        NAME,
        NAME,
        &[
            "nodeSelector.pool=edge",
            "tolerations[0].key=edge",
            "tolerations[0].operator=Exists",
            "affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].weight=1",
            "affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].podAffinityTerm.topologyKey=kubernetes.io/hostname",
            "topologySpreadConstraints[0].maxSkew=1",
            "topologySpreadConstraints[0].topologyKey=zone",
            "topologySpreadConstraints[0].whenUnsatisfiable=ScheduleAnyway",
            "priorityClassName=critical",
            "imagePullSecrets[0].name=regcred",
            "podAnnotations.team=edge",
            "podLabels.tier=ingress",
            "terminationGracePeriodSeconds=60",
            "preStopSleepSeconds=12",
            "podSecurityContext.runAsNonRoot=true",
            "logLevel=debug",
            "extraEnv[0].name=EXTRA",
            "extraEnv[0].value=1",
            "resources.limits.memory=512Mi",
        ],
    );
    let pod = pod_spec(&docs, NAME);
    assert_eq!(pod["nodeSelector"]["pool"], "edge");
    assert_eq!(pod["tolerations"][0]["key"], "edge");
    assert_eq!(pod["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"][0]["weight"], 1);
    assert_eq!(pod["topologySpreadConstraints"][0]["topologyKey"], "zone");
    assert_eq!(pod["priorityClassName"], "critical");
    assert_eq!(pod["imagePullSecrets"][0]["name"], "regcred");
    assert_eq!(pod["terminationGracePeriodSeconds"], 60);
    assert_eq!(pod["securityContext"]["runAsNonRoot"], true);
    let meta = &find(&docs, "Deployment", NAME).unwrap()["spec"]["template"]["metadata"];
    assert_eq!(meta["annotations"]["team"], "edge");
    assert_eq!(meta["labels"]["tier"], "ingress");
    let c = container(&docs, NAME);
    assert_eq!(c["lifecycle"]["preStop"]["exec"]["command"], serde_json::json!(["sleep", "12"]));
    assert_eq!(c["resources"]["limits"]["memory"], "512Mi");
    let env: Vec<(String, String)> =
        c["env"].as_array().unwrap().iter().map(|e| (e["name"].as_str().unwrap().into(), e["value"].as_str().unwrap().into())).collect();
    assert!(env.contains(&("RUST_LOG".into(), "debug".into())), "{env:?}");
    assert!(env.contains(&("EXTRA".into(), "1".into())), "{env:?}");
    // And by default none of these are present.
    let plain = pod_spec(&render(NAME, NAME, &[]), NAME);
    for key in
        ["nodeSelector", "tolerations", "affinity", "topologySpreadConstraints", "priorityClassName", "imagePullSecrets", "securityContext"]
    {
        assert!(plain[key].is_null(), "{key} is unset by default");
    }
    assert!(container(&render(NAME, NAME, &[]), NAME)["env"].is_null());
}

#[test]
fn service_values_reach_the_service() {
    if !helm() {
        return;
    }
    let docs = render(
        NAME,
        NAME,
        &[
            "service.annotations.lb/type=nlb",
            "service.labels.exposed=yes",
            "service.loadBalancerIP=203.0.113.10",
            "service.loadBalancerClass=example.com/lb",
            "service.loadBalancerSourceRanges[0]=10.0.0.0/8",
            "service.type=NodePort",
            "service.nodePorts.http=30080",
            "service.nodePorts.https=30443",
            "service.ports.http=8080",
            "service.ports.https=8443",
        ],
    );
    let svc = find(&docs, "Service", NAME).unwrap();
    assert_eq!(svc["metadata"]["annotations"]["lb/type"], "nlb");
    assert_eq!(svc["metadata"]["labels"]["exposed"], "yes");
    assert_eq!(svc["spec"]["type"], "NodePort");
    assert_eq!(svc["spec"]["loadBalancerIP"], "203.0.113.10");
    assert_eq!(svc["spec"]["loadBalancerClass"], "example.com/lb");
    assert_eq!(svc["spec"]["loadBalancerSourceRanges"][0], "10.0.0.0/8");
    let ports = svc["spec"]["ports"].as_array().unwrap();
    assert_eq!((ports[0]["port"].clone(), ports[0]["nodePort"].clone()), (serde_json::json!(8080), serde_json::json!(30080)));
    assert_eq!((ports[1]["port"].clone(), ports[1]["nodePort"].clone()), (serde_json::json!(8443), serde_json::json!(30443)));
}

#[test]
fn container_ports_stay_consistent_across_args_ports_and_services() {
    if !helm() {
        return;
    }
    let docs = render(
        NAME,
        NAME,
        &["containerPorts.http=8080", "containerPorts.https=8443", "containerPorts.health=9254", "containerPorts.config=19000"],
    );
    let a = args(&docs, NAME);
    for want in ["--http-port=8080", "--https-port=8443", "--healthz-port=9254", "--config-port=19000"] {
        assert!(a.iter().any(|x| x == want), "missing {want}: {a:?}");
    }
    let c = container(&docs, NAME);
    let ports: std::collections::BTreeMap<String, i64> =
        c["ports"].as_array().unwrap().iter().map(|p| (p["name"].as_str().unwrap().into(), p["containerPort"].as_i64().unwrap())).collect();
    assert_eq!(ports, [("config".into(), 19000), ("health".into(), 9254), ("http".into(), 8080), ("https".into(), 8443)].into());
    // Services and probes address the container by port name, so they follow.
    assert_eq!(find(&docs, "Service", NAME).unwrap()["spec"]["ports"][0]["targetPort"], "http");
    assert_eq!(find(&docs, "Service", "hyperbyte-gateway-config").unwrap()["spec"]["ports"][0]["port"], 19000);
    assert_eq!(c["readinessProbe"]["httpGet"]["port"], "health");
    assert_eq!(c["readinessProbe"]["httpGet"]["path"], "/readyz", "traffic only after the first config");
    assert_eq!(c["livenessProbe"]["httpGet"]["path"], "/healthz", "waiting for the API server is no reason to restart");
}

#[test]
fn objects_can_be_turned_off() {
    if !helm() {
        return;
    }
    let kinds = |docs: &[Value]| docs.iter().map(|d| d["kind"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let no_rbac = render(NAME, NAME, &["rbac.create=false"]);
    for kind in ["ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"] {
        assert!(!kinds(&no_rbac).contains(&kind.to_string()), "{kind} with rbac.create=false");
    }
    let no_gc = render(NAME, NAME, &["gatewayClass.create=false"]);
    assert!(!kinds(&no_gc).contains(&"GatewayClass".to_string()));
    let own_sa = render(NAME, NAME, &["serviceAccount.create=false", "serviceAccount.name=ingress-sa"]);
    assert!(!kinds(&own_sa).contains(&"ServiceAccount".to_string()));
    assert_eq!(pod_spec(&own_sa, NAME)["serviceAccountName"], "ingress-sa");
    assert_eq!(find(&own_sa, "ClusterRoleBinding", NAME).unwrap()["subjects"][0]["name"], "ingress-sa");
    let sa = render(NAME, NAME, &["serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::1:role/x"]);
    assert_eq!(
        find(&sa, "ServiceAccount", NAME).unwrap()["metadata"]["annotations"]["eks.amazonaws.com/role-arn"],
        "arn:aws:iam::1:role/x"
    );
    // A ServiceMonitor needs the metrics Service it selects.
    let only_monitor = render(NAME, NAME, &["metrics.serviceMonitor.enabled=true"]);
    assert!(!kinds(&only_monitor).contains(&"ServiceMonitor".to_string()));
    // Defaults create no optional objects.
    let plain = kinds(&render(NAME, NAME, &[]));
    for kind in ["ConfigMap", "PodDisruptionBudget", "ServiceMonitor", "PodMonitor"] {
        assert!(!plain.contains(&kind.to_string()), "{kind} is off by default");
    }
}

#[test]
fn values_never_change_the_selector() {
    // Deployment selectors are immutable: a value that changed them would break helm upgrade.
    if !helm() {
        return;
    }
    let selector = |set: &[&str]| find(&render(NAME, NAME, set), "Deployment", NAME).unwrap()["spec"]["selector"].clone();
    let base = selector(&[]);
    for set in [
        &["podLabels.tier=ingress"][..],
        &["image.tag=9.9.9"],
        &["replicaCount=3"],
        &["service.labels.a=b"],
        &["config.ssl-redirect=false"],
    ] {
        assert_eq!(selector(set), base, "{set:?} changed the selector");
    }
}

#[test]
fn names_fit_kubernetes_limits_with_long_release_names() {
    if !helm() {
        return;
    }
    let release = "a-long-release-name-for-the-gateway-in-production-eu"; // 53, Helm's maximum
    let docs = render(release, NAME, &["metrics.service.enabled=true", "config.ssl-redirect=false"]);
    for d in &docs {
        let name = d["metadata"]["name"].as_str().unwrap();
        assert!(name.len() <= 63, "{} {name} is {} characters", d["kind"], name.len());
    }
    let full = docs.iter().find(|d| d["kind"] == "Deployment").unwrap()["metadata"]["name"].as_str().unwrap().to_string();
    let a = args(&docs, &full);
    let config_svc = docs
        .iter()
        .find(|d| d["kind"] == "Service" && d["metadata"]["name"].as_str().unwrap().ends_with("config"))
        .expect("config Service");
    let want = format!("--config-service={NAME}/{}", config_svc["metadata"]["name"].as_str().unwrap());
    assert!(a.contains(&want), "the flag names the Service that exists: {want} in {a:?}");
    assert_ne!(config_svc["metadata"]["name"], full, "config Service and main Service stay distinct");
}

#[test]
fn name_overrides_apply() {
    if !helm() {
        return;
    }
    let docs = render("edge", NAME, &["fullnameOverride=ingress"]);
    assert!(find(&docs, "Deployment", "ingress").is_some());
    assert!(find(&docs, "Service", "ingress-config").is_some());
    let docs = render("edge", NAME, &["nameOverride=gw"]);
    assert!(find(&docs, "Deployment", "edge-gw").is_some());
}

#[test]
fn invalid_values_are_rejected_at_install_time() {
    if !helm() {
        return;
    }
    for set in [
        "gatewayMode=sharded",
        "httpsEngine=fastt",
        "httpEngine=nginx",
        "service.type=Loadbalancer",
        "replicaCount=-1",
        "service.externalTrafficPolicy=local",
        "preStopSleepSeconds=-5",
        "replicacount=2", // a misspelled key
    ] {
        let err = render_err(&[set]);
        assert!(err.contains("schema") || err.contains("values don't meet"), "{set}: {err}");
    }
}

/// `helm upgrade --reuse-values` renders this chart with the values of the release before,
/// new defaults left out. tests/values-0.1.3.yaml is that release's.
#[test]
fn the_values_of_an_older_release_still_render() {
    if !helm() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("hb-chart-{}", std::process::id()));
    let copied = Command::new("cp").arg("-r").arg(CHART).arg(&dir).status().unwrap();
    assert!(copied.success());
    std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/values-0.1.3.yaml"), dir.join("values.yaml")).unwrap();
    let render = |set: &[&str]| {
        let mut cmd = Command::new("helm");
        cmd.args(["template", "r"]).arg(&dir).args(["--namespace", "n"]);
        for s in set {
            cmd.args(["--set", s]);
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{set:?}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8(out.stdout).unwrap();
        serde_yaml::Deserializer::from_str(&text).map(|d| Value::deserialize(d).unwrap()).filter(|v| !v.is_null()).collect::<Vec<_>>()
    };
    let kinds = |docs: &[Value], kind: &str| docs.iter().filter(|d| d["kind"] == kind).count();
    let plain = render(&[]);
    assert_eq!((kinds(&plain, "Deployment"), kinds(&plain, "PodMonitor")), (1, 0));
    let monitored = render(&["metrics.serviceMonitor.enabled=true", "metrics.podMonitor.enabled=true", "metrics.dashboard.enabled=true"]);
    let monitor = monitored.iter().find(|d| d["kind"] == "PodMonitor").expect("a PodMonitor");
    assert_eq!(monitor["spec"]["podMetricsEndpoints"][0]["interval"], "30s");
    let dashboard =
        monitored.iter().find(|d| d["kind"] == "ConfigMap" && !d["data"]["hyperbyte-gateway.json"].is_null()).expect("the dashboard");
    assert_eq!(dashboard["metadata"]["labels"]["grafana_dashboard"], "1");
    std::fs::remove_dir_all(dir).unwrap();
}
