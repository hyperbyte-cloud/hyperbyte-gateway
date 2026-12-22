//! Which `nginx.ingress.kubernetes.io/*` annotations hyperbyte-gateway enforces, rejects,
//! or does not support. One list, checked against what the compiler actually reads.

use k8s_openapi::api::networking::v1::Ingress;
use serde::Serialize;

pub const PREFIX: &str = "nginx.ingress.kubernetes.io/";

/// Annotations the compiler reads and enforces (suffixes after `PREFIX`).
pub const ENFORCED: [&str; 38] = [
    "affinity",
    "app-root",
    "auth-realm",
    "auth-secret",
    "auth-type",
    "backend-protocol",
    "canary",
    "canary-by-header",
    "canary-by-header-value",
    "canary-weight",
    "cors-allow-credentials",
    "cors-allow-headers",
    "cors-allow-methods",
    "cors-allow-origin",
    "cors-expose-headers",
    "cors-max-age",
    "enable-cors",
    "force-ssl-redirect",
    "limit-burst-multiplier",
    "limit-connections",
    "limit-rpm",
    "limit-rps",
    "load-balance",
    "proxy-body-size",
    "proxy-buffer-size",
    "proxy-connect-timeout",
    "proxy-next-upstream",
    "proxy-next-upstream-tries",
    "proxy-read-timeout",
    "proxy-send-timeout",
    "proxy-ssl-verify",
    "rewrite-target",
    "session-cookie-max-age",
    "session-cookie-name",
    "ssl-redirect",
    "upstream-hash-by",
    "use-regex",
    "whitelist-source-range",
];

/// Snippet annotations: they paste raw nginx configuration, so an Ingress using one is not served.
pub const REJECTED: [&str; 4] = ["configuration-snippet", "server-snippet", "auth-snippet", "modsecurity-snippet"];

/// Access control this gateway does not have. Ignoring these would leave open what they
/// protect, so the Ingress answers 503. `auth-tls-*` do nothing without `auth-tls-secret`.
pub const REFUSED: [&str; 3] = ["auth-tls-secret", "auth-url", "denylist-source-range"];

/// Earlier releases of this project read `cors-enable`; it still works as `enable-cors`.
/// ingress-nginx itself has `allowlist-source-range` as `whitelist-source-range`.
const ALIASES: [&str; 2] = ["allowlist-source-range", "cors-enable"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Support {
    Enforced,
    /// The whole Ingress is not served.
    Rejected,
    /// Its routes answer 503.
    Refused,
    Unsupported,
}

/// How a full annotation key is handled. `None` for keys outside `nginx.ingress.kubernetes.io/`.
pub fn classify(key: &str) -> Option<Support> {
    let name = key.strip_prefix(PREFIX)?;
    Some(if ENFORCED.contains(&name) || ALIASES.contains(&name) {
        Support::Enforced
    } else if REJECTED.contains(&name) {
        Support::Rejected
    } else if REFUSED.contains(&name) {
        Support::Refused
    } else {
        Support::Unsupported
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub annotation: String,
    pub support: Support,
    pub message: String,
}

/// The annotations on `ing` that will not behave as on ingress-nginx, sorted by name.
pub fn audit(ing: &Ingress) -> Vec<Finding> {
    let mut out: Vec<Finding> = ing
        .metadata
        .annotations
        .iter()
        .flatten()
        .filter_map(|(key, _)| {
            let support = classify(key)?;
            let message = match support {
                Support::Enforced => return None,
                Support::Rejected => format!("{key} pastes raw nginx configuration; this Ingress is not served"),
                Support::Refused => format!("{key} is access control that hyperbyte-gateway does not support; this Ingress answers 503"),
                Support::Unsupported => format!("{key} is not supported by hyperbyte-gateway and is ignored"),
            };
            Some(Finding { annotation: key.clone(), support, message })
        })
        .collect();
    out.sort_by(|a, b| a.annotation.cmp(&b.annotation));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::networking::v1::Ingress;

    fn keys_in(source: &str) -> std::collections::BTreeSet<String> {
        let re = regex::Regex::new(r#""nginx\.ingress\.kubernetes\.io/([a-z-]+)""#).unwrap();
        re.captures_iter(source).map(|c| c[1].to_string()).collect()
    }

    #[test]
    fn registry_matches_what_the_compiler_reads() {
        let mut read = keys_in(include_str!("compile.rs"));
        read.extend(keys_in(include_str!("watch.rs")));
        let mut known: std::collections::BTreeSet<String> = ENFORCED.iter().chain(REJECTED.iter()).map(|s| s.to_string()).collect();
        known.extend(ALIASES.iter().chain(REFUSED.iter()).map(|s| s.to_string()));
        known.insert("auth-tls-verify-client".into());
        assert_eq!(read, known, "update ENFORCED/REJECTED when the compiler starts or stops reading an annotation");
    }

    #[test]
    fn classify_examples() {
        assert_eq!(classify("nginx.ingress.kubernetes.io/auth-url"), Some(Support::Refused));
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
                "nginx.ingress.kubernetes.io/auth-url": "http://auth",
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
