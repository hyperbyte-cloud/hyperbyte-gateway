//! What this gateway does with each setting of ingress-nginx: its
//! `nginx.ingress.kubernetes.io/*` annotations and the keys of its ConfigMap.
//!
//! `nginx_settings.txt` has all of them, by the names in ingress-nginx's own program. Tests
//! hold it against those names and against what the compiler reads.

use std::collections::HashMap;
use std::sync::OnceLock;

use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::api::networking::v1::Ingress;
use serde::Serialize;

use crate::plan::{Elsewhere, ExternalAuth, ExternalAuthText, NextUpstream, Protocol, Template};

pub const PREFIX: &str = "nginx.ingress.kubernetes.io/";

const SETTINGS: &str = include_str!("nginx_settings.txt");

/// Not in ingress-nginx: earlier releases of this project read `cors-enable`, and it still
/// works as `enable-cors`.
const OUR_OWN: &str = "cors-enable";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Support {
    Enforced,
    /// The whole Ingress is not served.
    Rejected,
    /// Its routes answer 503: they should be protected in a way that is not supported.
    Refused,
    Unsupported,
}

/// The word `nginx_settings.txt` has for a setting; `kind` is `annotation` or `configmap`.
fn status(kind: &str, name: &str) -> Option<&'static str> {
    static ALL: OnceLock<HashMap<(&str, &str), &str>> = OnceLock::new();
    let all = ALL.get_or_init(|| settings(SETTINGS).map(|(kind, name, status)| ((kind, name), status)).collect());
    all.get(&(kind, name)).copied()
}

/// Kind, name and status of each line that is not a comment.
fn settings(text: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    text.lines().filter(|line| !line.starts_with('#')).filter_map(|line| {
        let mut words = line.split_whitespace();
        Some((words.next()?, words.next()?, words.next().unwrap_or("")))
    })
}

/// How a full annotation key is handled. `None` for keys outside `nginx.ingress.kubernetes.io/`.
pub fn classify(key: &str) -> Option<Support> {
    let name = key.strip_prefix(PREFIX)?;
    Some(match status("annotation", name) {
        // Nothing here for it to change is as good as done.
        Some("supported" | "tuning") => Support::Enforced,
        Some("rejected") => Support::Rejected,
        _ if name == OUR_OWN => Support::Enforced,
        _ => Support::Unsupported,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub annotation: String,
    pub support: Support,
    pub message: String,
}

/// Settings for which `false` asks for something this gateway does not do. For all others that
/// it lacks, off is what it does.
const FALSE_MATTERS: [&str; 4] = ["ignore-invalid-headers", "session-cookie-secure", "strict-validate-path-type", "use-http2"];

/// Whether `value` turns off what this gateway does not do anyway.
fn is_off(name: &str, value: &str) -> bool {
    let value = value.trim();
    value.is_empty() || !FALSE_MATTERS.contains(&name) && ["false", "off"].iter().any(|off| value.eq_ignore_ascii_case(off))
}

/// What becomes of a value that a supported annotation has on ingress-nginx but not here.
fn unsupported_value(name: &str, value: &str) -> Option<(Support, String)> {
    let value = value.trim();
    let ignored = |what: String| Some((Support::Unsupported, what));
    match name {
        "auth-type" if !value.is_empty() && !value.eq_ignore_ascii_case("basic") => {
            Some((Support::Refused, format!("{value:?} is not supported; this Ingress answers 503")))
        }
        "auth-url" => refused_unless(ExternalAuth::new(&ExternalAuthText { url: value, ..Default::default() }, false)),
        "auth-signin" => {
            refused_unless(ExternalAuth::new(&ExternalAuthText { url: "http://a", signin: value, ..Default::default() }, false))
        }
        "auth-request-redirect" => {
            refused_unless(ExternalAuth::new(&ExternalAuthText { url: "http://a", request_redirect: value, ..Default::default() }, false))
        }
        "permanent-redirect" | "temporal-redirect" if !value.is_empty() => {
            if !super::access::is_url_or_path(value) {
                return ignored(format!("{value:?} is no http:// or https:// address and no path"));
            }
            Elsewhere::new(302, value, false).err().map(|why| (Support::Refused, format!("{why}; this Ingress answers 503")))
        }
        "auth-secret-type" if !["", "auth-file", "auth-map"].contains(&value) => {
            Some((Support::Refused, format!("{value:?} is not supported; this Ingress answers 503")))
        }
        "auth-tls-error-page" if !value.is_empty() && !super::access::is_url(value) => {
            ignored(format!("{value:?} is no http:// or https:// address; clients without a good certificate get 400"))
        }
        "satisfy" if !["", "all", "any"].contains(&value) => ignored(format!("{value:?} is not supported; all checks have to pass")),
        "backend-protocol" if Protocol::parse(value).is_none() => {
            ignored(format!("{value:?} is not supported; the backend is sent plain HTTP"))
        }
        "load-balance" if !["", "round_robin", "least_conn"].contains(&value) => {
            ignored(format!("{value:?} is not supported; endpoints take turns (round_robin)"))
        }
        // There it takes a `proxy-ssl-secret` with the CA; without one nothing is verified.
        "proxy-ssl-verify" if ["on", "true"].iter().any(|on| value.eq_ignore_ascii_case(on)) => ignored(
            "the backend's certificate has to be signed by a public CA; ingress-nginx verifies only with proxy-ssl-secret, \
             which is not supported"
                .into(),
        ),
        "affinity" if value != "cookie" => ignored(format!("{value:?} is not supported; clients are not pinned to an endpoint")),
        "upstream-hash-by" => match Template::parse(value) {
            Err(what) if !value.is_empty() => ignored(format!("{what} is not supported; endpoints take turns (round_robin)")),
            _ => None,
        },
        "proxy-next-upstream" => {
            let unknown = NextUpstream::unknown(value);
            if unknown.is_empty() {
                return None;
            }
            ignored(format!("{} is not supported and is ignored", unknown.join(", ")))
        }
        _ => None,
    }
}

fn refused_unless(read: Result<ExternalAuth, String>) -> Option<(Support, String)> {
    read.err().map(|why| (Support::Refused, format!("{why}; this Ingress answers 503")))
}

/// The annotations on `ing` that will not behave as on ingress-nginx, sorted by name.
pub fn audit(ing: &Ingress) -> Vec<Finding> {
    let annotations = ing.metadata.annotations.iter().flatten();
    // A BTreeMap: they come sorted.
    annotations
        .filter_map(|(key, value)| {
            let name = key.strip_prefix(PREFIX)?;
            let (support, message) = match classify(key)? {
                Support::Enforced | Support::Refused => {
                    let (support, message) = unsupported_value(name, value)?;
                    (support, format!("{key}: {message}"))
                }
                Support::Rejected => (Support::Rejected, format!("{key} pastes raw nginx configuration; this Ingress is not served")),
                Support::Unsupported if is_off(name, value) => return None,
                Support::Unsupported => (Support::Unsupported, format!("{key} is not supported by hyperbyte-gateway and is ignored")),
            };
            Some(Finding { annotation: key.clone(), support, message })
        })
        .collect()
}

/// The keys of the controller's ConfigMap that will not do what they do on ingress-nginx.
pub fn audit_configmap(config: &ConfigMap) -> Vec<Finding> {
    let data = config.data.iter().flatten();
    data.filter_map(|(key, value)| {
        let message = match status("configmap", key) {
            Some("supported" | "tuning") => return None,
            Some("rejected") => format!("{key} pastes raw nginx configuration and has no effect"),
            _ if is_off(key, value) || (key == "use-http2" && value.trim() == "true") => return None,
            _ => format!("{key} is not supported by hyperbyte-gateway and is ignored"),
        };
        Some(Finding { annotation: key.clone(), support: Support::Unsupported, message })
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::networking::v1::Ingress;

    fn keys_in(source: &str) -> std::collections::BTreeSet<String> {
        let re = regex::Regex::new(r#""nginx\.ingress\.kubernetes\.io/([a-z-]+)""#).unwrap();
        re.captures_iter(source).map(|c| c[1].to_string()).collect()
    }

    fn named(text: &str, statuses: &[&str]) -> std::collections::BTreeSet<String> {
        settings(text).filter(|(_, _, status)| statuses.contains(status)).map(|(kind, name, _)| format!("{kind} {name}")).collect()
    }

    /// Nothing that ingress-nginx has may go without a decision. For a newer ingress-nginx,
    /// replace the file of names and give each new one a status.
    #[test]
    fn every_setting_of_ingress_nginx_has_a_status() {
        let theirs = named(include_str!("../../tests/data/ingress-nginx-v1.15.1.txt"), &[""]);
        let ours = named(SETTINGS, &["supported", "rejected", "missing", "left-out", "tuning"]);
        assert!(theirs.len() > 300, "{}", theirs.len());
        assert_eq!(theirs.difference(&ours).collect::<Vec<_>>(), Vec::<&String>::new(), "without a status");
        assert_eq!(ours.difference(&theirs).collect::<Vec<_>>(), Vec::<&String>::new(), "not in ingress-nginx");
    }

    #[test]
    fn what_is_said_to_be_supported_is_what_the_compiler_reads() {
        let mut read = keys_in(include_str!("compile.rs"));
        read.extend(keys_in(include_str!("watch.rs")));
        read.extend(keys_in(include_str!("access.rs")));
        let mut known: std::collections::BTreeSet<String> = named(SETTINGS, &["supported", "rejected"])
            .iter()
            .filter_map(|line| Some(line.strip_prefix("annotation ")?.to_string()))
            .collect();
        known.insert(OUR_OWN.into());
        assert_eq!(read, known);
        let source = [include_str!("compile.rs"), include_str!("access.rs")].concat();
        for line in named(SETTINGS, &["supported"]) {
            if let Some(key) = line.strip_prefix("configmap ") {
                assert!(source.contains(&format!("\"{key}\"")), "ConfigMap key {key}");
            }
        }
    }

    #[test]
    fn a_value_that_does_nothing_is_reported() {
        let findings = |name: &str, value: &str| {
            let ing: Ingress =
                serde_json::from_value(serde_json::json!({"metadata": {"annotations": {format!("{PREFIX}{name}"): value}}})).unwrap();
            audit(&ing).into_iter().map(|f| (f.support, f.message)).collect::<Vec<_>>()
        };
        for (name, value, says) in [
            ("upstream-hash-by", "$geoip_city", "$geoip_city is not supported"),
            ("backend-protocol", "FCGI", "plain HTTP"),
            ("load-balance", "ewma", "round_robin"),
            ("proxy-ssl-verify", "on", "proxy-ssl-secret"),
            ("proxy-next-upstream", "error http_418", "http_418"),
            ("custom-http-errors", "404", "ignored"),
            ("a-new-one", "x", "ignored"),
            ("satisfy", "some", "all checks"),
            ("permanent-redirect", "x", "no http://"),
            ("auth-tls-error-page", "/no", "400"),
            ("auth-proxy-set-headers", "a/b", "ignored"),
        ] {
            let found = findings(name, value);
            assert!(found.len() == 1 && found[0].0 == Support::Unsupported && found[0].1.contains(says), "{name}: {found:?}");
        }
        for (name, value, says) in [
            ("auth-type", "digest", "digest"),
            ("auth-secret-type", "auth-x", "auth-x"),
            ("auth-url", "http://$http_x_service/", "$http_x_service"),
            ("auth-url", "auth.svc", "no http://"),
            ("auth-signin", "https://a/$geoip_city", "$geoip_city"),
            ("permanent-redirect", "https://$arg_to/", "choose the host"),
            ("temporal-redirect", "https://a/$geoip_city", "$geoip_city"),
        ] {
            let found = findings(name, value);
            assert!(found.len() == 1 && found[0].0 == Support::Refused && found[0].1.contains(says), "{name}: {found:?}");
        }
        for (name, value) in [
            ("upstream-hash-by", "$cookie_user-$uri"),
            ("backend-protocol", "grpcs"),
            ("load-balance", "round_robin"),
            ("proxy-next-upstream", "error timeout http_502 non_idempotent"),
            ("auth-type", "basic"),
            ("auth-url", "https://$host/oauth2/auth"),
            ("auth-signin", "https://$host/oauth2/start?rd=$escaped_request_uri"),
            ("auth-tls-error-page", "https://a/no"),
            ("satisfy", "any"),
            ("permanent-redirect", "https://a$request_uri"),
            ("permanent-redirect", "/x"),
            ("server-alias", "b,~^c$"),
            ("proxy-buffers-number", "8"),
            // Off is what it is here.
            ("enable-modsecurity", "false"),
            ("service-upstream", "false"),
        ] {
            assert_eq!(findings(name, value), [], "{name}: {value}");
        }
    }

    #[test]
    fn a_configmap_is_audited_too() {
        let config: ConfigMap = serde_json::from_value(serde_json::json!({"data": {
            "allow-snippet-annotations": "false", "proxy-body-size": "8m", "worker-processes": "4", "use-http2": "true",
            "http-snippet": "x", "global-auth-url": "http://a", "ssl-protocols": "TLSv1.3", "use-forwarded-headers": "true"
        }}))
        .unwrap();
        let found = audit_configmap(&config);
        let names: Vec<&str> = found.iter().map(|f| f.annotation.as_str()).collect();
        assert_eq!(names, ["http-snippet", "ssl-protocols"]);
    }

    #[test]
    fn classify_examples() {
        assert_eq!(classify("nginx.ingress.kubernetes.io/auth-url"), Some(Support::Enforced));
        assert_eq!(classify("nginx.ingress.kubernetes.io/server-snippet"), Some(Support::Rejected));
        assert_eq!(classify("nginx.ingress.kubernetes.io/ssl-redirect"), Some(Support::Enforced));
        assert_eq!(classify("nginx.ingress.kubernetes.io/cors-enable"), Some(Support::Enforced));
        assert_eq!(classify("kubernetes.io/ingress.class"), None);
        assert_eq!(classify("example.com/anything"), None);
    }

    #[test]
    fn audit_lists_unsupported_and_rejected_only() {
        let ing: Ingress = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "a", "namespace": "n", "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/server-snippet": "x",
                "nginx.ingress.kubernetes.io/auth-url": "http://$arg_who",
                "kubernetes.io/ingress.class": "nginx"
            }},
            "spec": {}
        }))
        .unwrap();
        let findings = audit(&ing);
        let got: Vec<(&str, Support)> = findings.iter().map(|f| (f.annotation.as_str(), f.support)).collect();
        assert_eq!(
            got,
            vec![
                ("nginx.ingress.kubernetes.io/auth-url", Support::Refused),
                ("nginx.ingress.kubernetes.io/server-snippet", Support::Rejected),
            ]
        );
        assert!(findings[0].message.contains("503"), "{}", findings[0].message);
        assert!(findings[1].message.contains("not served"), "{}", findings[1].message);
    }
}
