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
    let results = audit_documents(MANIFESTS, "nginx", false).unwrap();
    let names: Vec<&str> = results.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, vec!["shop/login", "shop/legacy", "shop/clean"]);
    assert_eq!(results[0].1.len(), 1, "only auth-url; ssl-redirect is enforced");
    assert_eq!(results[1].1[0].annotation, "nginx.ingress.kubernetes.io/server-snippet");
    assert!(results[2].1.is_empty());
}

#[test]
fn audit_skips_other_classes() {
    let other = MANIFESTS.replace("ingressClassName: nginx", "ingressClassName: traefik");
    assert!(audit_documents(&other, "nginx", false).unwrap().is_empty());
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
