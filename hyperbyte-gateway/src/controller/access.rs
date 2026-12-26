//! Who may use an Ingress, read from its annotations, the ConfigMap and Secrets.
//!
//! What cannot be read or is not supported keeps everybody out: an Ingress that should be
//! protected is never served as if it were not.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ipnet::IpNet;
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use k8s_openapi::api::networking::v1::Ingress;

use super::compile::{annotation, net_or_address, object_name, truthy, Indexed};
use crate::plan::{BasicAuth, Blocked, ClientAuth, Elsewhere, ExternalAuth, ExternalAuthText, HostClientAuth, Mode, Pattern};

/// Resolved once for all paths of an Ingress.
#[derive(Clone, Default)]
pub(super) struct Access {
    pub whitelist: Vec<IpNet>,
    pub denylist: Vec<IpNet>,
    pub auth: Option<Arc<BasicAuth>>,
    pub external: Option<Arc<ExternalAuth>>,
    pub satisfy_any: bool,
    pub denied: bool,
    /// Nobody gets to the backend: they are sent there.
    pub elsewhere: Option<Elsewhere>,
    /// `no-auth-locations`: paths that start so need no login.
    open: Vec<String>,
    /// `force-ssl-redirect`.
    pub force_https: bool,
    /// `no-tls-redirect-locations`.
    plain: Vec<String>,
}

/// Where a CA looks whether a domain is ours. It brings no password.
const CHALLENGES: &str = "/.well-known/acme-challenge";

impl Access {
    pub fn is_open(&self, path: &str) -> bool {
        self.open.iter().any(|start| path.starts_with(start.as_str()))
    }

    /// Never redirected to HTTPS.
    pub fn stays_plain(&self, path: &str) -> bool {
        self.plain.iter().any(|start| path.starts_with(start.as_str()))
    }
}

pub(super) fn access_of(view: &Indexed<'_>, ing: &Ingress, rejected: &mut Vec<String>) -> Access {
    let paths = |key| entries(setting(view.config, key).unwrap_or(CHALLENGES)).map(str::to_string).collect();
    let mut out = Access {
        satisfy_any: annotation(ing, "nginx.ingress.kubernetes.io/satisfy").is_some_and(|v| v.trim() == "any"),
        force_https: annotation(ing, "nginx.ingress.kubernetes.io/force-ssl-redirect")
            .as_deref()
            .or_else(|| setting(view.config, "force-ssl-redirect"))
            .is_some_and(truthy),
        open: paths("no-auth-locations"),
        plain: paths("no-tls-redirect-locations"),
        ..Access::default()
    };
    let mut deny = |why: String| {
        rejected.push(format!("{}: {why}; answering 503 instead of serving it unprotected", object_name(&ing.metadata)));
        out.denied = true;
    };
    match whitelist_of(ing, view.config) {
        Ok(nets) => out.whitelist = nets,
        Err(why) => deny(why),
    }
    match denylist_of(ing, view.config) {
        Ok(nets) => out.denylist = nets,
        Err(why) => deny(why),
    }
    match auth_of(view, ing) {
        Ok(auth) => out.auth = auth.map(Arc::new),
        Err(why) => deny(why),
    }
    match external_of(ing, view.config) {
        Ok(external) => out.external = external.map(Arc::new),
        Err(why) => deny(why),
    }
    out
}

/// Something other than the password is wrong with the access control of `ing`.
pub(super) fn denied_anyway(ing: &Ingress) -> bool {
    whitelist_of(ing, None).is_err() || denylist_of(ing, None).is_err() || external_of(ing, None).is_err()
}

fn setting<'a>(config: Option<&'a ConfigMap>, key: &str) -> Option<&'a str> {
    config?.data.as_ref()?.get(key).map(String::as_str)
}

fn entries(list: &str) -> impl Iterator<Item = &str> {
    list.split(',').map(str::trim).filter(|entry| !entry.is_empty())
}

/// CIDRs or single addresses. One bad entry is an error, as on ingress-nginx: guessing could
/// lock users out or let everyone in.
fn nets(name: &str, list: &str) -> Result<Vec<IpNet>, String> {
    entries(list).map(|entry| net_or_address(entry).ok_or_else(|| format!("{name} entry {entry:?} is not an address or CIDR"))).collect()
}

/// The ConfigMap's list applies to Ingresses without their own.
fn whitelist_of(ing: &Ingress, config: Option<&ConfigMap>) -> Result<Vec<IpNet>, String> {
    let own = annotation(ing, "nginx.ingress.kubernetes.io/whitelist-source-range")
        .or_else(|| annotation(ing, "nginx.ingress.kubernetes.io/allowlist-source-range"));
    nets("whitelist-source-range", own.as_deref().or_else(|| setting(config, "whitelist-source-range")).unwrap_or(""))
}

fn denylist_of(ing: &Ingress, config: Option<&ConfigMap>) -> Result<Vec<IpNet>, String> {
    let own = annotation(ing, "nginx.ingress.kubernetes.io/denylist-source-range");
    nets("denylist-source-range", own.as_deref().or_else(|| setting(config, "denylist-source-range")).unwrap_or(""))
}

/// `auth-realm`, safe to put between quotes in a header.
pub(super) fn with_realm(mut auth: BasicAuth, ing: &Ingress) -> BasicAuth {
    if let Some(realm) = annotation(ing, "nginx.ingress.kubernetes.io/auth-realm") {
        auth.realm = realm.chars().filter(|c| !c.is_control() && !matches!(c, '"' | '\\')).collect();
    }
    auth
}

/// Namespace and name of the Secret that an annotation refers to.
fn reference(ing: &Ingress, value: &str) -> (String, String) {
    let own = ing.metadata.namespace.as_deref().unwrap_or("");
    let (namespace, name) = value.trim().split_once('/').unwrap_or((own, value.trim()));
    (namespace.to_string(), name.to_string())
}

/// The Secrets that Ingresses take users or CAs from, whatever keys they have.
pub(crate) fn secrets_used(ingresses: &[Ingress]) -> BTreeSet<(String, String)> {
    let of = |ing: &Ingress| {
        let named =
            [annotation(ing, "nginx.ingress.kubernetes.io/auth-secret"), annotation(ing, "nginx.ingress.kubernetes.io/auth-tls-secret")];
        named.into_iter().flatten().map(|value| reference(ing, &value)).collect::<Vec<_>>()
    };
    ingresses.iter().flat_map(of).collect()
}

/// The users an Ingress's `auth-type` asks for; an error when they cannot be loaded.
fn auth_of(view: &Indexed<'_>, ing: &Ingress) -> Result<Option<BasicAuth>, String> {
    let kind = annotation(ing, "nginx.ingress.kubernetes.io/auth-type").unwrap_or_default().trim().to_ascii_lowercase();
    if kind.is_empty() {
        return Ok(None);
    }
    if kind != "basic" {
        return Err(format!("auth-type {kind} is not supported"));
    }
    let Some(named) = annotation(ing, "nginx.ingress.kubernetes.io/auth-secret") else {
        return Err("auth-type is set without auth-secret".into());
    };
    let (ns, name) = reference(ing, &named);
    let secret = view.secret(&ns, &name);
    let users = match annotation(ing, "nginx.ingress.kubernetes.io/auth-secret-type").as_deref().map(str::trim) {
        None | Some("" | "auth-file") => {
            secret.and_then(users_in_file).ok_or_else(|| format!("auth-secret {ns}/{name} is missing or has no `auth` key"))
        }
        Some("auth-map") => secret.and_then(users_in_map).ok_or_else(|| format!("auth-secret {ns}/{name} is missing or not text")),
        Some(other) => Err(format!("auth-secret-type {other:?} is neither auth-file nor auth-map")),
    }?;
    Ok(Some(with_realm(users, ing)))
}

fn users_in_file(secret: &Secret) -> Option<BasicAuth> {
    let text = std::str::from_utf8(&secret.data.as_ref()?.get("auth")?.0).ok()?;
    Some(BasicAuth::from_htpasswd(text))
}

/// Each key is a user, and its value the password's hash.
fn users_in_map(secret: &Secret) -> Option<BasicAuth> {
    let mut lines = String::new();
    for (user, hash) in secret.data.iter().flatten() {
        // Of a value with more lines, only the first can be meant.
        let hash = std::str::from_utf8(&hash.0).ok()?.trim().lines().next().unwrap_or("");
        // An empty one would let the user in without a password.
        if !hash.is_empty() {
            lines.push_str(&format!("{user}:{hash}\n"));
        }
    }
    Some(BasicAuth::from_htpasswd(&lines))
}

/// The Ingress's own service, else the ConfigMap's for all.
fn external_of(ing: &Ingress, config: Option<&ConfigMap>) -> Result<Option<ExternalAuth>, String> {
    let rules = ing.spec.as_ref().and_then(|spec| spec.rules.as_deref()).unwrap_or(&[]);
    let aliases = annotation(ing, "nginx.ingress.kubernetes.io/server-alias").unwrap_or_default();
    let any_host = rules.is_empty()
        || rules.iter().any(|rule| rule.host.as_deref().unwrap_or("").is_empty())
        || entries(&aliases).any(|alias| alias.starts_with('~') || alias.ends_with(".*"));
    let own = |key: &str| annotation(ing, key).unwrap_or_default();
    let url = own("nginx.ingress.kubernetes.io/auth-url");
    if !url.trim().is_empty() {
        let text = ExternalAuthText {
            url: &url,
            method: &own("nginx.ingress.kubernetes.io/auth-method"),
            signin: &own("nginx.ingress.kubernetes.io/auth-signin"),
            signin_redirect_param: &own("nginx.ingress.kubernetes.io/auth-signin-redirect-param"),
            request_redirect: &own("nginx.ingress.kubernetes.io/auth-request-redirect"),
            response_headers: &own("nginx.ingress.kubernetes.io/auth-response-headers"),
            always_set_cookie: truthy(&own("nginx.ingress.kubernetes.io/auth-always-set-cookie")),
        };
        return ExternalAuth::new(&text, any_host).map(Some);
    }
    let global = |key: &str| setting(config, key).unwrap_or("");
    let wanted = annotation(ing, "nginx.ingress.kubernetes.io/enable-global-auth").is_none_or(|v| truthy(&v));
    if !wanted || global("global-auth-url").trim().is_empty() {
        return Ok(None);
    }
    let text = ExternalAuthText {
        url: global("global-auth-url"),
        method: global("global-auth-method"),
        signin: global("global-auth-signin"),
        signin_redirect_param: global("global-auth-signin-redirect-param"),
        request_redirect: global("global-auth-request-redirect"),
        response_headers: global("global-auth-response-headers"),
        always_set_cookie: false,
    };
    ExternalAuth::new(&text, any_host).map(Some).map_err(|why| format!("configmap key global-{why}"))
}

/// The certificate that `ing` wants from the clients of its hosts.
pub(super) fn client_auth_of(view: &Indexed<'_>, ing: &Ingress, rejected: &mut Vec<String>) -> Option<HostClientAuth> {
    let named = annotation(ing, "nginx.ingress.kubernetes.io/auth-tls-secret").filter(|v| !v.trim().is_empty())?;
    let verify = annotation(ing, "nginx.ingress.kubernetes.io/auth-tls-verify-client").unwrap_or_default();
    let mode = match verify.trim() {
        "off" => return Some(HostClientAuth::Off),
        "optional" => Mode::Optional,
        "optional_no_ca" => Mode::OptionalNoCa,
        // Whatever else is written there means on, as on ingress-nginx.
        _ => Mode::On,
    };
    let (ns, name) = reference(ing, &named);
    let load = || -> Result<ClientAuth, String> {
        let data = view.secret(&ns, &name).and_then(|secret| secret.data.as_ref()).ok_or("the Secret is missing")?;
        if data.contains_key("ca.crl") {
            return Err("revocation lists (ca.crl) are not supported".into());
        }
        let ca = data.get("ca.crt").ok_or("the Secret has no `ca.crt`")?;
        let depth = annotation(ing, "nginx.ingress.kubernetes.io/auth-tls-verify-depth").and_then(|v| v.trim().parse().ok());
        // Zero is no depth there either.
        let mut auth = ClientAuth::new(mode, &ca.0, depth.filter(|depth| *depth > 0).unwrap_or(1))?;
        if let Some(subject) = annotation(ing, "nginx.ingress.kubernetes.io/auth-tls-match-cn").filter(|v| !v.trim().is_empty()) {
            auth.subject = Some(regex::Regex::new(subject.trim()).map_err(|e| format!("auth-tls-match-cn: {e}"))?);
        }
        auth.error_page =
            annotation(ing, "nginx.ingress.kubernetes.io/auth-tls-error-page").map(|v| v.trim().to_string()).filter(|v| is_url(v));
        auth.pass_certificate =
            annotation(ing, "nginx.ingress.kubernetes.io/auth-tls-pass-certificate-to-upstream").is_some_and(|v| truthy(&v));
        Ok(auth)
    };
    Some(match load() {
        Ok(auth) => HostClientAuth::Asked(Arc::new(auth)),
        Err(why) => {
            let ingress = object_name(&ing.metadata);
            rejected.push(format!(
                "{ingress}: auth-tls-secret {ns}/{name}: {why}; answering 403 for its hosts instead of serving them unprotected"
            ));
            HostClientAuth::Broken
        }
    })
}

pub(super) fn is_url(text: &str) -> bool {
    (text.starts_with("http://") || text.starts_with("https://")) && http::HeaderValue::from_str(text).is_ok()
}

pub(super) fn is_url_or_path(text: &str) -> bool {
    is_url(text) || text.starts_with('/') && http::HeaderValue::from_str(text).is_ok()
}

/// `block-cidrs`, `block-user-agents` and `block-referers`. An entry that cannot be read is
/// left out and reported; refusing everybody for it would take every host down.
pub(super) fn blocked(data: &BTreeMap<String, String>, rejected: &mut Vec<String>) -> Blocked {
    let list = |key: &str| entries(data.get(key).map_or("", String::as_str));
    let mut bad = |key: &str, entry: &str| rejected.push(format!("configmap key {key}: {entry:?} cannot be read, and blocks nobody"));
    let mut out = Blocked::default();
    for entry in list("block-cidrs") {
        match net_or_address(entry) {
            Some(net) => out.nets.push(net),
            None => bad("block-cidrs", entry),
        }
    }
    for (key, patterns) in [("block-user-agents", &mut out.agents), ("block-referers", &mut out.referers)] {
        for entry in list(key) {
            // nginx takes them with or without quotes.
            match Pattern::parse(entry.trim_matches('"')) {
                Ok(pattern) => patterns.push(pattern),
                Err(_) => bad(key, entry),
            }
        }
    }
    out
}
