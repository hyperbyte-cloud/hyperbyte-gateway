//! `hyperbyte-gateway audit`: list the Ingresses that will not behave as on ingress-nginx.

use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::api::networking::v1::Ingress;
use serde::{Deserialize, Serialize};

use crate::controller::annotations::{audit_configmap, Finding, Support};
use crate::controller::events::reportable;
use crate::controller::WatchConfig;

#[derive(Debug, Serialize)]
pub struct IngressReport {
    pub ingress: String,
    pub findings: Vec<Finding>,
}

fn config(class: &str, without_class: bool) -> WatchConfig {
    WatchConfig { class_name: class.to_string(), watch_without_class: without_class, ..WatchConfig::default() }
}

fn report_one(ing: &Ingress, cfg: &WatchConfig) -> Option<(String, Vec<Finding>)> {
    if !crate::controller::compile_selects(ing, cfg) {
        return None;
    }
    let name = format!("{}/{}", ing.metadata.namespace.as_deref().unwrap_or("default"), ing.metadata.name.as_deref().unwrap_or(""));
    Some((name, reportable(ing, cfg)))
}

/// What the controller's ConfigMap is called when ingress-nginx is installed from its chart
/// or its manifests, now and in earlier versions.
const USUAL_CONFIGMAPS: [&str; 2] = ["ingress-nginx-controller", "nginx-configuration"];

const CONFIGMAP: &str = "ConfigMap ";

/// The global settings in `config`, for a report.
pub fn report_configmap(config: &ConfigMap) -> (String, Vec<Finding>) {
    let meta = &config.metadata;
    let name = format!("{CONFIGMAP}{}/{}", meta.namespace.as_deref().unwrap_or("default"), meta.name.as_deref().unwrap_or(""));
    (name, audit_configmap(config))
}

/// Every Ingress in a multi-document YAML stream that this controller would serve, with
/// its findings (empty when it carries over unchanged). So with ingress-nginx's ConfigMap:
/// `configmap` (`namespace/name`), or what has one of its usual names. Other kinds are ignored.
pub fn audit_documents(
    yaml: &str,
    class: &str,
    without_class: bool,
    configmap: Option<&str>,
) -> anyhow::Result<Vec<(String, Vec<Finding>)>> {
    let cfg = config(class, without_class);
    let mut out = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(yaml) {
        let value = serde_yaml::Value::deserialize(doc)?;
        let kind = |value: &serde_yaml::Value| value.get("kind").and_then(|k| k.as_str()).map(str::to_string);
        // `kubectl get -o yaml` prints one List; an IngressList's items carry no kind.
        let (items, implied) = match kind(&value).as_deref() {
            Some("List") => (value.get("items").and_then(|i| i.as_sequence()).cloned().unwrap_or_default(), false),
            Some("IngressList") => (value.get("items").and_then(|i| i.as_sequence()).cloned().unwrap_or_default(), true),
            _ => (vec![value], false),
        };
        for item in items.iter().filter(|item| kind(item).as_deref() == Some("ConfigMap")) {
            let config: ConfigMap = serde_json::from_value(serde_json::to_value(item)?)?;
            let (name, namespace) = (config.metadata.name.as_deref().unwrap_or(""), config.metadata.namespace.as_deref());
            let wanted = match configmap.map(|spec| spec.split_once('/').unwrap_or(("", spec))) {
                // A manifest may leave the namespace to whoever applies it.
                Some((ns, n)) => n == name && namespace.is_none_or(|have| ns.is_empty() || have == ns),
                None => USUAL_CONFIGMAPS.contains(&name),
            };
            if wanted {
                out.push(report_configmap(&config));
            }
        }
        for item in items.iter().filter(|item| implied || kind(item).as_deref() == Some("Ingress")) {
            let ing: Ingress = serde_json::from_value(serde_json::to_value(item)?)?;
            out.extend(report_one(&ing, &cfg));
        }
    }
    Ok(out)
}

/// The same for Ingresses already in a cluster.
pub fn audit_ingresses(ingresses: &[Ingress], class: &str, without_class: bool) -> Vec<(String, Vec<Finding>)> {
    let cfg = config(class, without_class);
    ingresses.iter().filter_map(|ing| report_one(ing, &cfg)).collect()
}

/// 0 when everything carries over, 1 when an annotation is unsupported, 2 when a snippet is rejected.
pub fn exit_code(results: &[(String, Vec<Finding>)]) -> i32 {
    let all = results.iter().flat_map(|(_, f)| f.iter());
    let mut code = 0;
    for f in all {
        code = code.max(match f.support {
            Support::Rejected | Support::Refused => 2,
            Support::Unsupported => 1,
            Support::Enforced => 0,
        });
    }
    code
}

pub fn render_text(results: &[(String, Vec<Finding>)]) -> String {
    let mut out = String::new();
    for (name, findings) in results {
        for f in findings {
            let support = match f.support {
                Support::Rejected => "rejected",
                Support::Refused => "refused",
                Support::Unsupported => "unsupported",
                Support::Enforced => "enforced",
            };
            out.push_str(&format!("{name}  {}  {support}  {}\n", f.annotation, f.message));
        }
    }
    let (configs, results): (Vec<_>, Vec<_>) = results.iter().partition(|(name, _)| name.starts_with(CONFIGMAP));
    for (name, findings) in configs {
        out.push_str(&format!("{name} checked, {} settings need attention.\n", findings.len()));
    }
    let affected = results.iter().filter(|(_, f)| !f.is_empty()).count();
    out.push_str(&format!(
        "{} Ingresses checked, {} carry over unchanged, {} need attention.\n",
        results.len(),
        results.len() - affected,
        affected
    ));
    out
}

pub fn render_json(results: &[(String, Vec<Finding>)]) -> String {
    let reports: Vec<IngressReport> =
        results.iter().map(|(ingress, findings)| IngressReport { ingress: ingress.clone(), findings: findings.clone() }).collect();
    serde_json::to_string_pretty(&reports).unwrap_or_else(|_| "[]".into())
}
