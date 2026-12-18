//! deploy/install.yaml grants what the controller needs and nothing a data plane uses.

use serde::Deserialize;
use serde_json::Value;

fn documents() -> Vec<Value> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/install.yaml")).unwrap();
    serde_yaml::Deserializer::from_str(&text).map(|d| Value::deserialize(d).unwrap()).filter(|v| !v.is_null()).collect()
}

fn find<'a>(docs: &'a [Value], kind: &str, name: &str) -> Option<&'a Value> {
    docs.iter().find(|d| d["kind"] == kind && d["metadata"]["name"] == name)
}

fn grants(role: &Value, resource: &str, verb: &str) -> bool {
    role["rules"].as_array().unwrap().iter().any(|rule| {
        let has = |key: &str, want: &str| rule[key].as_array().is_some_and(|items| items.iter().any(|i| i == want || i == "*"));
        has("resources", resource) && has("verbs", verb)
    })
}

#[test]
fn data_planes_get_no_rbac_and_the_controller_cannot_manage_bindings() {
    let docs = documents();
    assert!(find(&docs, "ClusterRole", "hyperbyte-gateway-dataplane").is_none(), "data planes have no API access to grant");
    let controller = find(&docs, "ClusterRole", "hyperbyte-gateway").unwrap();
    for verb in ["create", "update", "patch", "delete"] {
        assert!(!grants(controller, "clusterrolebindings", verb), "clusterrolebindings {verb}");
    }
    assert!(!grants(controller, "clusterroles", "bind"));
    assert!(grants(controller, "tokenreviews", "create"), "the config channel validates data-plane tokens");
    assert!(!grants(controller, "secrets", "create"), "Secret writes stay in the controller's namespace");
}

#[test]
fn the_ca_secret_is_written_only_in_the_controller_namespace() {
    let docs = documents();
    let role = find(&docs, "Role", "hyperbyte-gateway").expect("namespaced Role");
    assert_eq!(role["metadata"]["namespace"], "hyperbyte-gateway");
    assert!(grants(role, "secrets", "create"));
    let binding = find(&docs, "RoleBinding", "hyperbyte-gateway").expect("RoleBinding");
    assert_eq!(binding["roleRef"]["kind"], "Role");
    assert_eq!(binding["subjects"][0]["name"], "hyperbyte-gateway");
}

#[test]
fn the_config_service_reaches_the_controllers_config_port() {
    let docs = documents();
    let svc = find(&docs, "Service", "hyperbyte-gateway-config").expect("config Service");
    assert_eq!(svc["metadata"]["namespace"], "hyperbyte-gateway");
    assert_eq!(svc["spec"]["type"].as_str().unwrap_or("ClusterIP"), "ClusterIP");
    assert_eq!(svc["spec"]["ports"][0]["port"], 18000);
    let deploy = find(&docs, "Deployment", "hyperbyte-gateway").unwrap();
    let pod = &deploy["spec"]["template"];
    for (key, value) in svc["spec"]["selector"].as_object().unwrap() {
        assert_eq!(&pod["metadata"]["labels"][key], value);
    }
    let args: Vec<&str> = pod["spec"]["containers"][0]["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
    assert!(args.contains(&"--config-port=18000"), "{args:?}");
    assert!(args.contains(&"--config-service=hyperbyte-gateway/hyperbyte-gateway-config"), "{args:?}");
}

#[test]
fn the_controller_waits_for_endpoint_removal_before_shutting_down() {
    let docs = documents();
    let deploy = find(&docs, "Deployment", "hyperbyte-gateway").unwrap();
    let c = &deploy["spec"]["template"]["spec"]["containers"][0];
    assert_eq!(c["lifecycle"]["preStop"]["exec"]["command"], serde_json::json!(["sleep", "5"]));
}
