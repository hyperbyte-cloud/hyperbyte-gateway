//! Who gets in: how address, password and an outside service's word are put together.

use std::net::IpAddr;

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};

use crate::template::{RequestVars, Template};

/// What the checks made so far come to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    In,
    /// 403.
    Forbidden,
    /// 401.
    Unauthorized,
    /// The service at `auth-url` has the last word.
    Ask,
}

/// `address` and `password`: whether they are right, or `None` where the route has no such
/// rule. In nginx's order. With `any` (`satisfy: any`) one of them will do.
pub fn weigh(any: bool, address: Option<bool>, password: Option<bool>, external: bool) -> Verdict {
    if any && (address == Some(true) || password == Some(true)) {
        return Verdict::In;
    }
    if external && (any || address != Some(false) && password != Some(false)) {
        return Verdict::Ask;
    }
    match (address, password) {
        // To somebody who could still give a password, that is the better answer.
        (Some(false), Some(false)) if any => Verdict::Unauthorized,
        (Some(false), _) => Verdict::Forbidden,
        (_, Some(false)) => Verdict::Unauthorized,
        _ => Verdict::In,
    }
}

/// Whether `ip` may in, by `denylist-source-range` and `whitelist-source-range`; `None`
/// without either.
pub fn address(deny: &[IpNet], allow: &[IpNet], ip: IpAddr) -> Option<bool> {
    let among = |nets: &[IpNet]| nets.iter().any(|net| net.contains(&ip));
    if among(deny) {
        return Some(false);
    }
    // Not being refused is no recommendation.
    (!allow.is_empty()).then(|| among(allow))
}

/// `auth-url` and what goes with it.
#[derive(Debug)]
pub struct ExternalAuth {
    pub url: Template,
    /// `auth-method`; GET unless set.
    pub method: Option<http::Method>,
    /// `auth-signin`, with the parameter that says where to return to.
    pub signin: Option<Template>,
    /// `auth-request-redirect`: `X-Auth-Request-Redirect` for the service.
    pub redirect: Option<Template>,
    /// `auth-response-headers`: what of the service's answer the backend gets.
    pub response_headers: Vec<http::HeaderName>,
    pub always_set_cookie: bool,
}

/// The annotations or ConfigMap keys of an [`ExternalAuth`], as they are written.
#[derive(Debug, Default)]
pub struct ExternalAuthText<'a> {
    pub url: &'a str,
    pub method: &'a str,
    pub signin: &'a str,
    pub signin_redirect_param: &'a str,
    pub request_redirect: &'a str,
    pub response_headers: &'a str,
    pub always_set_cookie: bool,
}

impl ExternalAuth {
    /// `any_host`: the route answers for hosts of the client's choosing. An address made of
    /// one would let the client bring its own service to vouch for it.
    pub fn new(text: &ExternalAuthText<'_>, any_host: bool) -> Result<Self, String> {
        let template = |name: &str, value: &str| Template::parse(value).map_err(|what| format!("{name}: {what} is not supported"));
        let url = text.url.trim();
        let Some(rest) = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")) else {
            return Err(format!("auth-url {url:?} is no http:// or https:// address"));
        };
        let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
        if authority.is_empty() || authority.contains('@') {
            return Err(format!("auth-url {url:?} names no host"));
        }
        for variable in authority.split('$').skip(1).map(|v| v.trim_start_matches('{')) {
            let name = &variable[..variable.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(variable.len())];
            if name != "host" && name != "http_host" {
                return Err(format!("auth-url: the client would choose the service with ${name}"));
            }
            if any_host {
                return Err(format!("auth-url: the client would choose the service with ${name}, on an Ingress for any host"));
            }
        }
        let method = match text.method.trim() {
            "" => None,
            name => {
                let known = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
                let method = known.contains(&name).then(|| http::Method::from_bytes(name.as_bytes()).ok()).flatten();
                Some(method.ok_or_else(|| format!("auth-method {name:?}"))?)
            }
        };
        let response_headers = text.response_headers.split(',').map(str::trim).filter(|name| !name.is_empty());
        let response_headers: Result<Vec<http::HeaderName>, String> =
            response_headers.map(|name| name.parse().map_err(|_| format!("auth-response-headers: {name:?} is no header name"))).collect();
        let optional = |name: &str, value: &str| if value.trim().is_empty() { Ok(None) } else { template(name, value).map(Some) };
        Ok(Self {
            url: template("auth-url", url)?,
            method,
            signin: optional("auth-signin", &with_return_address(text.signin.trim(), text.signin_redirect_param.trim()))?,
            redirect: optional("auth-request-redirect", text.request_redirect)?,
            response_headers: response_headers?,
            always_set_cookie: text.always_set_cookie,
        })
    }

    /// Where to ask about a request, unless its `Host` would make another place of it:
    /// `a:80@elsewhere` is a host `a` to the routing and `elsewhere` to a URL.
    pub fn service_for(&self, vars: &RequestVars<'_>) -> Option<String> {
        is_plain(vars.host).then(|| self.url.text(vars))
    }

    pub fn signin_location(&self, vars: &RequestVars<'_>) -> Option<String> {
        self.signin.as_ref().map(|signin| signin.text(vars))
    }
}

/// A name or an address, and perhaps a port.
fn is_plain(host: &str) -> bool {
    let (name, port) = match host.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((v6, rest)) if v6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') => ("v6", rest),
        _ => host.split_at(host.find(':').unwrap_or(host.len())),
    };
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && (port.is_empty() || port.strip_prefix(':').is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit())))
}

/// ingress-nginx adds where the client wanted to go, unless the address already says so.
fn with_return_address(signin: &str, param: &str) -> String {
    if signin.is_empty() {
        return String::new();
    }
    let param = if param.is_empty() { "rd" } else { param };
    let query = signin.split_once('?').map(|(_, query)| query).filter(|query| !query.is_empty());
    let there =
        |query: &str| query.split('&').any(|pair| pair.split_once('=').is_some_and(|(name, value)| name == param && !value.is_empty()));
    match query {
        Some(query) if there(query) => signin.into(),
        _ => {
            let joint = if query.is_some() { '&' } else { '?' };
            format!("{signin}{joint}{param}=$pass_access_scheme://$http_host$escaped_request_uri")
        }
    }
}

/// `block-cidrs`, `block-user-agents` and `block-referers`: refused everywhere.
#[derive(Debug, Default)]
pub struct Blocked {
    pub nets: Vec<IpNet>,
    pub agents: Vec<Pattern>,
    pub referers: Vec<Pattern>,
}

impl Blocked {
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty() && self.agents.is_empty() && self.referers.is_empty()
    }

    /// `header` gives the value of a request header.
    pub fn stops<'a>(&self, ip: IpAddr, header: impl Fn(&str) -> Option<&'a str>) -> bool {
        let matches = |patterns: &[Pattern], name| !patterns.is_empty() && patterns.iter().any(|p| p.matches(header(name).unwrap_or("")));
        self.nets.iter().any(|net| net.contains(&ip)) || matches(&self.agents, "user-agent") || matches(&self.referers, "referer")
    }
}

/// A value of nginx's `map`: `~regex`, `~*regex` in any case, or the text itself in any case.
#[derive(Debug)]
pub enum Pattern {
    Text(String),
    Regex(Regex),
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Self, regex::Error> {
        let build = |regex: &str, any_case| RegexBuilder::new(regex).case_insensitive(any_case).build().map(Self::Regex);
        match (text.strip_prefix("~*"), text.strip_prefix('~')) {
            (Some(regex), _) => build(regex, true),
            (_, Some(regex)) => build(regex, false),
            _ => Ok(Self::Text(text.to_string())),
        }
    }

    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Text(text) => text.eq_ignore_ascii_case(value),
            Self::Regex(regex) => regex.is_match(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every combination, held against what the words say.
    #[test]
    fn all_means_all_and_any_means_any() {
        let states = [None, Some(false), Some(true)];
        for (address, password) in states.iter().flat_map(|a| states.iter().map(move |p| (*a, *p))) {
            let given = [address, password];
            for external in [false, true] {
                let all = weigh(false, address, password, external);
                let any = weigh(true, address, password, external);
                let failed = given.contains(&Some(false));
                let passed = given.contains(&Some(true));
                assert_eq!(all == Verdict::In, !failed && !external, "all of {given:?} {external}");
                assert_eq!(all == Verdict::Ask, !failed && external, "all of {given:?} {external}");
                assert_eq!(any == Verdict::In, passed || !failed && !external, "any of {given:?} {external}");
                assert_eq!(any == Verdict::Ask, !passed && external, "any of {given:?} {external}");
            }
        }
        assert_eq!(weigh(false, Some(false), Some(false), false), Verdict::Forbidden, "the address comes first");
        assert_eq!(weigh(true, Some(false), Some(false), false), Verdict::Unauthorized, "a password would help");
    }

    #[test]
    fn a_refused_address_stays_refused() {
        let nets = |list: &[&str]| list.iter().map(|net| net.parse().unwrap()).collect::<Vec<IpNet>>();
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        for (deny, allow, want) in [
            (&[][..], &[][..], None),
            (&["10.0.0.0/24"], &[], Some(false)),
            (&["10.0.0.0/24"], &["10.0.0.7/32"], Some(false)),
            (&["10.9.0.0/24"], &["10.0.0.7/32"], Some(true)),
            (&["10.9.0.0/24"], &[], None),
            (&[], &["10.9.0.0/24"], Some(false)),
        ] {
            assert_eq!(address(&nets(deny), &nets(allow), ip), want, "{deny:?} {allow:?}");
        }
    }

    #[test]
    fn the_client_cannot_choose_who_vouches_for_it() {
        let new = |url: &str, any_host| ExternalAuth::new(&ExternalAuthText { url, ..Default::default() }, any_host);
        for url in ["http://auth.svc/check", "https://$host/oauth2/auth", "https://${host}:4180/", "http://a?u=$http_x_user"] {
            assert!(new(url, false).is_ok(), "{url}");
        }
        for url in [
            "",
            "auth.svc",
            "ftp://a/",
            "http:///x",
            "http://$http_x_auth/",
            "http://$arg_a.svc/",
            "http://a@b/",
            "https://$best_http_host/",
            "http://a/$unknown",
        ] {
            assert!(new(url, false).is_err(), "{url}");
        }
        assert!(new("https://$host/oauth2/auth", true).is_err(), "for any host, that is any service");
        assert!(new("http://auth.svc/?h=$host", true).is_ok(), "as an argument it does no harm");
    }

    #[test]
    fn a_host_header_does_not_lead_to_another_service() {
        let auth = ExternalAuth::new(&ExternalAuthText { url: "http://$http_host/", ..Default::default() }, false).unwrap();
        let service = |host| {
            auth.service_for(&RequestVars {
                target: "/",
                path: "/",
                query: "",
                host,
                client: "",
                secure: false,
                pass_scheme: "http",
                best_host: host,
                method: "GET",
                headers: &[],
                captures: &[],
            })
        };
        for host in ["a", "a.example:8080", "10.0.0.1", "[fd00::1]:80", "x_y-z.example."] {
            assert_eq!(service(host), Some(format!("http://{host}/")));
        }
        for host in
            ["a:80@evil", "evil/.a", "evil?.a", "evil#.a", "evil\\.a", "a@evil", "[evil/]", "a:80:evil", "[::1]evil", "a b", "%65vil"]
        {
            assert_eq!(service(host), None, "{host}");
        }
    }

    #[test]
    fn the_sign_in_page_learns_where_to_return_to() {
        let returns = "$pass_access_scheme://$http_host$escaped_request_uri";
        for (signin, param, want) in [
            ("https://a/start", "", format!("https://a/start?rd={returns}")),
            ("https://a/start", "next", format!("https://a/start?next={returns}")),
            ("https://a/start?x=1", "", format!("https://a/start?x=1&rd={returns}")),
            ("https://a/start?rd=$escaped_request_uri", "", "https://a/start?rd=$escaped_request_uri".into()),
            ("", "", String::new()),
        ] {
            assert_eq!(with_return_address(signin, param), want);
        }
    }

    #[test]
    fn blocked_patterns_are_nginxs() {
        let pattern = |text| Pattern::parse(text).unwrap();
        assert!(pattern("curl/8").matches("CURL/8") && !pattern("curl/8").matches("curl/8.1"));
        assert!(pattern("~*bot").matches("GoogleBot/2") && !pattern("~bot").matches("GoogleBot/2"));
        assert!(Pattern::parse("~*(").is_err());
    }
}
