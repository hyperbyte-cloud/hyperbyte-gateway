//! Warning Events on Ingresses that use annotations hyperbyte-gateway does not honour.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use k8s_openapi::api::core::v1::ObjectReference;
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};

use crate::controller::annotations::{audit, Finding, Support};
use crate::controller::compile::{ingress_selected, WatchConfig};

const REPORTING_CONTROLLER: &str = "hyperbyte.cloud/ingress";

fn fnv64(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

/// Findings for an Ingress this controller serves; nothing for other classes.
pub fn reportable(ing: &Ingress, cfg: &WatchConfig) -> Vec<Finding> {
    if !ingress_selected(ing, cfg) {
        return Vec::new();
    }
    audit(ing)
}

/// A Warning Event about one finding. The name is stable per Ingress and annotation, so
/// emitting it again updates the same Event instead of adding a new one.
pub fn event_for(ing: &Ingress, f: &Finding, reporting_instance: &str) -> Event {
    let name = ing.metadata.name.clone().unwrap_or_default();
    let reason = match f.support {
        Support::Rejected => "RejectedSnippet",
        Support::Refused => "UnsupportedAccessControl",
        _ => "UnsupportedAnnotation",
    };
    Event {
        metadata: ObjectMeta {
            name: Some(format!("{name}.{:016x}", fnv64(&f.annotation))),
            namespace: ing.metadata.namespace.clone(),
            ..ObjectMeta::default()
        },
        event_time: Some(MicroTime(k8s_openapi::jiff::Timestamp::now())),
        type_: Some("Warning".into()),
        reason: Some(reason.into()),
        action: Some("Compile".into()),
        note: Some(f.message.clone()),
        reporting_controller: Some(REPORTING_CONTROLLER.into()),
        reporting_instance: Some(reporting_instance.into()),
        regarding: Some(ObjectReference {
            api_version: Some("networking.k8s.io/v1".into()),
            kind: Some("Ingress".into()),
            name: Some(name),
            namespace: ing.metadata.namespace.clone(),
            uid: ing.metadata.uid.clone(),
            resource_version: ing.metadata.resource_version.clone(),
            ..ObjectReference::default()
        }),
        ..Event::default()
    }
}

/// Remembers what was reported: each annotation value on each Ingress is reported once.
/// Status updates change an Ingress's resourceVersion but not its annotations, so they
/// report nothing new. Entries for deleted Ingresses are dropped by [`EventLog::forget_missing`].
#[derive(Default)]
pub struct EventLog {
    /// Ingress uid to the (annotation, value) pairs already reported.
    seen: Mutex<HashMap<String, HashSet<(String, String)>>>,
}

impl EventLog {
    pub fn unreported(&self, ing: &Ingress, findings: &[Finding]) -> Vec<Finding> {
        let uid = ing.metadata.uid.clone().unwrap_or_default();
        let annotations = ing.metadata.annotations.as_ref();
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let reported = seen.entry(uid).or_default();
        findings
            .iter()
            .filter(|f| {
                let value = annotations.and_then(|a| a.get(&f.annotation)).cloned().unwrap_or_default();
                reported.insert((f.annotation.clone(), value))
            })
            .cloned()
            .collect()
    }

    /// Forget every Ingress whose uid is not in `live_uids`.
    pub fn forget_missing<'a>(&self, live_uids: impl IntoIterator<Item = &'a str>) {
        let live: HashSet<&str> = live_uids.into_iter().collect();
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).retain(|uid, _| live.contains(uid.as_str()));
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::annotations::{Finding, Support};
    use crate::controller::compile::WatchConfig;

    fn ingress(class: Option<&str>, annotations: serde_json::Value) -> Ingress {
        let mut spec = serde_json::json!({});
        if let Some(c) = class {
            spec["ingressClassName"] = serde_json::json!(c);
        }
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": "shop", "namespace": "web", "uid": "u-1", "resourceVersion": "7", "annotations": annotations},
            "spec": spec
        }))
        .unwrap()
    }

    fn finding(key: &str, support: Support) -> Finding {
        Finding { annotation: key.into(), support, message: "m".into() }
    }

    #[test]
    fn event_names_are_stable() {
        let ing = ingress(Some("nginx"), serde_json::json!({}));
        let f = finding("nginx.ingress.kubernetes.io/auth-url", Support::Unsupported);
        let a = event_for(&ing, &f, "pod-a");
        let b = event_for(&ing, &f, "pod-b");
        assert_eq!(a.metadata.name, b.metadata.name);
        assert!(a.metadata.name.as_deref().unwrap().starts_with("shop."), "{:?}", a.metadata.name);
        assert_eq!(a.metadata.namespace.as_deref(), Some("web"));
        let other = event_for(&ing, &finding("nginx.ingress.kubernetes.io/custom-http-errors", Support::Unsupported), "pod-a");
        assert_ne!(a.metadata.name, other.metadata.name);
    }

    #[test]
    fn warning_reason_matches_support() {
        let ing = ingress(Some("nginx"), serde_json::json!({}));
        let e = event_for(&ing, &finding("nginx.ingress.kubernetes.io/auth-url", Support::Unsupported), "p");
        assert_eq!(e.type_.as_deref(), Some("Warning"));
        assert_eq!(e.reason.as_deref(), Some("UnsupportedAnnotation"));
        assert_eq!(e.reporting_controller.as_deref(), Some("hyperbyte.cloud/ingress"));
        assert_eq!(e.regarding.as_ref().and_then(|r| r.uid.as_deref()), Some("u-1"));
        let r = event_for(&ing, &finding("nginx.ingress.kubernetes.io/server-snippet", Support::Rejected), "p");
        assert_eq!(r.reason.as_deref(), Some("RejectedSnippet"));
    }

    #[test]
    fn audit_skips_other_classes() {
        let cfg = WatchConfig::default();
        let url = serde_json::json!({"nginx.ingress.kubernetes.io/auth-url": "auth.svc"});
        assert!(reportable(&ingress(Some("traefik"), url.clone()), &cfg).is_empty());
        assert!(reportable(&ingress(None, url.clone()), &cfg).is_empty(), "no class without --watch-ingress-without-class");
        assert_eq!(reportable(&ingress(Some("nginx"), url), &cfg).len(), 1);
    }

    #[test]
    fn a_status_update_is_not_reported_again() {
        let log = EventLog::default();
        let ing = ingress(Some("nginx"), serde_json::json!({"nginx.ingress.kubernetes.io/auth-url": "http://a"}));
        let f = vec![finding("nginx.ingress.kubernetes.io/auth-url", Support::Unsupported)];
        assert_eq!(log.unreported(&ing, &f).len(), 1);
        assert!(log.unreported(&ing, &f).is_empty());
        let mut newer = ing.clone();
        newer.metadata.resource_version = Some("8".into());
        assert!(log.unreported(&newer, &f).is_empty());
    }

    #[test]
    fn a_changed_value_is_reported_again() {
        let log = EventLog::default();
        let f = vec![finding("nginx.ingress.kubernetes.io/auth-url", Support::Unsupported)];
        let a = ingress(Some("nginx"), serde_json::json!({"nginx.ingress.kubernetes.io/auth-url": "http://a"}));
        let b = ingress(Some("nginx"), serde_json::json!({"nginx.ingress.kubernetes.io/auth-url": "http://b"}));
        assert_eq!(log.unreported(&a, &f).len(), 1);
        assert_eq!(log.unreported(&b, &f).len(), 1);
    }

    #[test]
    fn deleted_ingresses_are_forgotten() {
        let log = EventLog::default();
        let ing = ingress(Some("nginx"), serde_json::json!({"nginx.ingress.kubernetes.io/auth-url": "http://a"}));
        let f = vec![finding("nginx.ingress.kubernetes.io/auth-url", Support::Unsupported)];
        log.unreported(&ing, &f);
        log.forget_missing(["u-1"]);
        assert_eq!(log.tracked(), 1);
        log.forget_missing(std::iter::empty());
        assert_eq!(log.tracked(), 0);
    }
}
