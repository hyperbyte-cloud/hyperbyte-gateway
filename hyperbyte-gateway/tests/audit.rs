//! `hyperbyte-gateway audit`: which Ingresses will not behave as on ingress-nginx.

use hyperbyte_gateway::audit::audit_documents;

const MANIFESTS: &str = r#"
apiVersion: apps/v1
kind: Deployment
metadata: {name: app, namespace: shop}
spec: {}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: login
  namespace: shop
  annotations:
    nginx.ingress.kubernetes.io/auth-url: "http://auth/check"
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
spec:
  ingressClassName: nginx
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy
  namespace: shop
  annotations:
    nginx.ingress.kubernetes.io/server-snippet: "return 403;"
spec:
  ingressClassName: nginx
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: clean
  namespace: shop
spec:
  ingressClassName: nginx
"#;

#[test]
fn audit_documents_reads_multi_doc_yaml() {
    let results = audit_documents(MANIFESTS, "nginx", false, None).unwrap();
    let names: Vec<&str> = results.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, vec!["shop/login", "shop/legacy", "shop/clean"]);
    assert_eq!(results[0].1.len(), 1, "only auth-url; ssl-redirect is enforced");
    assert_eq!(results[1].1[0].annotation, "nginx.ingress.kubernetes.io/server-snippet");
    assert!(results[2].1.is_empty());
}

#[test]
fn audit_skips_other_classes() {
    let other = MANIFESTS.replace("ingressClassName: nginx", "ingressClassName: traefik");
    assert!(audit_documents(&other, "nginx", false, None).unwrap().is_empty());
}

fn run_audit(yaml: &str) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!("hb-audit-{}-{}", std::process::id(), yaml.len()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("ingress.yaml");
    std::fs::write(&file, yaml).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hyperbyte-gateway")).args(["audit", "-f"]).arg(&file).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn binary_exit_codes() {
    let docs: Vec<&str> = MANIFESTS.split("---").collect();
    let (clean, _) = run_audit(docs[3]);
    assert_eq!(clean, 0);
    let (unsupported, text) = run_audit(&docs[1].replace("auth-url", "custom-http-errors"));
    assert_eq!(unsupported, 1, "{text}");
    assert!(text.contains("shop/login") && text.contains("custom-http-errors") && text.contains("unsupported"), "{text}");
    let (refused, text) = run_audit(docs[1]);
    assert_eq!(refused, 2, "{text}");
    assert!(text.contains("auth-url") && text.contains("refused"), "{text}");
    let (rejected, text) = run_audit(MANIFESTS);
    assert_eq!(rejected, 2, "{text}");
}

/// What `kubectl get ingress -A -o yaml` prints, and the API's own list, whose items do not
/// say what they are.
#[test]
fn lists_are_looked_into() {
    let item = |kind: &str| {
        format!(
            "- metadata: {{name: login, namespace: shop, annotations: {{nginx.ingress.kubernetes.io/auth-url: 'https://a'}}}}\n  \
             spec: {{ingressClassName: nginx}}\n{kind}"
        )
    };
    let list = format!("kind: List\nitems:\n{}- kind: Service\n  metadata: {{name: s}}\n", item("  kind: Ingress\n"));
    let api = format!("kind: IngressList\nitems:\n{}", item(""));
    for yaml in [list, api] {
        let results = audit_documents(&yaml, "nginx", false, None).unwrap();
        assert_eq!(results.len(), 1, "{yaml}");
        assert_eq!(results[0].1.len(), 1, "{yaml}");
    }
}

/// The global settings are where a migration goes wrong without anyone noticing.
#[test]
fn the_controllers_configmap_is_checked_too() {
    let config = |name: &str| {
        format!(
            "kind: ConfigMap\nmetadata: {{name: {name}, namespace: infra}}\ndata: {{proxy-body-size: 8m, use-forwarded-headers: 'true'}}\n"
        )
    };
    let found = |yaml: &str, which| audit_documents(yaml, "nginx", false, which).unwrap();
    let usual = found(&config("ingress-nginx-controller"), None);
    assert_eq!(usual.len(), 1);
    assert_eq!(usual[0].0, "ConfigMap infra/ingress-nginx-controller");
    assert_eq!(usual[0].1.iter().map(|f| f.annotation.as_str()).collect::<Vec<_>>(), ["use-forwarded-headers"]);
    assert!(found(&config("an-app"), None).is_empty(), "somebody else's");
    assert_eq!(found(&config("mine"), Some("infra/mine")).len(), 1);
    assert!(found(&config("mine"), Some("other/mine")).is_empty());
    let (code, text) = run_audit(&config("ingress-nginx-controller"));
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("NO effect") && text.contains("0 Ingresses checked"), "{text}");
}
