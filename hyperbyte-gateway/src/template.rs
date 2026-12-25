//! Text with nginx variables: `upstream-hash-by`, `auth-url` and `auth-signin`.

use std::sync::Arc;

/// Text and nginx variables, as in `$request_method-${cookie_user}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    parts: Arc<[Part]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(String),
    RequestUri,
    /// The path as nginx matches it, without what follows a `?`.
    Uri,
    Args,
    Arg(String),
    /// The name alone, in lower case.
    Host,
    HttpHost,
    /// `$binary_remote_addr` is the same address in fewer bytes.
    RemoteAddr,
    Scheme,
    /// The scheme and the host as the client used them, perhaps with a proxy in between.
    PassScheme,
    BestHost,
    /// `$request_uri` as one value of a query.
    EscapedUri,
    Method,
    Header(String),
    Cookie(String),
    /// `$1`: what a group of the path's pattern matched.
    Capture(usize),
}

/// The request, as both engines can describe it.
pub struct RequestVars<'a> {
    /// As the client sent it, with its query.
    pub target: &'a str,
    /// Normalized.
    pub path: &'a str,
    pub query: &'a str,
    /// The `Host` header.
    pub host: &'a str,
    pub client: &'a str,
    pub secure: bool,
    /// What [`crate::plan::Origin`] says, where it matters.
    pub pass_scheme: &'a str,
    pub best_host: &'a str,
    pub method: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    /// `$0` first, then the groups.
    pub captures: &'a [String],
}

impl Template {
    /// The error names the variable that is not known here.
    pub fn parse(expr: &str) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut rest = expr.trim();
        while !rest.is_empty() {
            let Some(after) = rest.strip_prefix('$') else {
                let end = rest.find('$').unwrap_or(rest.len());
                parts.push(Part::Text(rest[..end].to_string()));
                rest = &rest[end..];
                continue;
            };
            let word = |s: &str| s.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(s.len());
            let (name, tail) = match after.strip_prefix('{') {
                // nginx's captures have one digit: `$10` is `$1` and a zero.
                None if after.starts_with(|c: char| c.is_ascii_digit()) => after.split_at(1),
                Some(braced) => braced.split_once('}').ok_or_else(|| format!("{expr:?} has no closing brace"))?,
                None => after.split_at(word(after)),
            };
            parts.push(Part::variable(name).ok_or_else(|| format!("${name}"))?);
            rest = tail;
        }
        if parts.is_empty() {
            return Err("nothing".into());
        }
        Ok(Self { parts: parts.into() })
    }

    /// The same as text.
    pub fn text(&self, input: &RequestVars<'_>) -> String {
        String::from_utf8_lossy(&self.material(input)).into_owned()
    }

    /// The bytes to hash. What a request does not have counts as empty, as in nginx.
    pub fn material(&self, input: &RequestVars<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        for part in self.parts.iter() {
            match part {
                Part::Text(text) => out.extend_from_slice(text.as_bytes()),
                Part::RequestUri => out.extend_from_slice(input.target.as_bytes()),
                Part::Uri => out.extend_from_slice(input.path.as_bytes()),
                Part::Args => out.extend_from_slice(input.query.as_bytes()),
                Part::Arg(name) => out.extend_from_slice(find_pair(input.query, '&', name).unwrap_or("").as_bytes()),
                Part::Host => out.extend_from_slice(host_name(input.host).to_ascii_lowercase().as_bytes()),
                Part::HttpHost => out.extend_from_slice(input.host.as_bytes()),
                Part::RemoteAddr => out.extend_from_slice(input.client.as_bytes()),
                Part::Scheme => out.extend_from_slice(if input.secure { b"https" } else { b"http" }),
                Part::PassScheme => out.extend_from_slice(input.pass_scheme.as_bytes()),
                Part::BestHost => out.extend_from_slice(input.best_host.as_bytes()),
                Part::EscapedUri => out.extend_from_slice(escape_component(input.target).as_bytes()),
                Part::Capture(n) => out.extend_from_slice(input.captures.get(*n).map_or("", String::as_str).as_bytes()),
                Part::Method => out.extend_from_slice(input.method.as_bytes()),
                Part::Header(name) => {
                    let found = input.headers.iter().find(|(have, _)| {
                        have.len() == name.len()
                            && have.bytes().zip(name.bytes()).all(|(a, b)| if b == b'_' { a == b'-' } else { a.to_ascii_lowercase() == b })
                    });
                    out.extend_from_slice(found.map_or("", |(_, value)| value).as_bytes());
                }
                Part::Cookie(name) => {
                    let cookies = input.headers.iter().filter(|(have, _)| have.eq_ignore_ascii_case("cookie"));
                    out.extend_from_slice(cookies.filter_map(|(_, raw)| find_pair(raw, ';', name)).next().unwrap_or("").as_bytes());
                }
            }
        }
        out
    }
}

impl Part {
    fn variable(name: &str) -> Option<Self> {
        let named = |prefix: &str| name.strip_prefix(prefix).filter(|rest| !rest.is_empty()).map(str::to_ascii_lowercase);
        Some(match name {
            "request_uri" => Self::RequestUri,
            "uri" | "document_uri" => Self::Uri,
            "args" | "query_string" => Self::Args,
            "host" => Self::Host,
            "http_host" => Self::HttpHost,
            "remote_addr" | "binary_remote_addr" => Self::RemoteAddr,
            "scheme" => Self::Scheme,
            "pass_access_scheme" => Self::PassScheme,
            "best_http_host" => Self::BestHost,
            "escaped_request_uri" => Self::EscapedUri,
            "request_method" => Self::Method,
            digit if digit.len() == 1 && digit.as_bytes()[0].is_ascii_digit() => Self::Capture(usize::from(digit.as_bytes()[0] - b'0')),
            _ => {
                named("arg_").map(Self::Arg).or_else(|| named("cookie_").map(Self::Cookie)).or_else(|| named("http_").map(Self::Header))?
            }
        })
    }
}

/// The value of `name` in `a=1&b=2`. nginx ignores the case of the name.
fn find_pair<'a>(list: &'a str, separator: char, name: &str) -> Option<&'a str> {
    list.split(separator).find_map(|pair| {
        let (have, value) = pair.trim_start().split_once('=')?;
        have.trim_end().eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

/// Everything but letters, digits and `-_.~` as `%XX`.
pub fn escape_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `host` without its port. An IPv6 address keeps its brackets.
fn host_name(host: &str) -> &str {
    match host.rfind(':') {
        Some(at) if !host[at..].contains(']') => &host[..at],
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(expr: &str) -> String {
        let headers = [("X-User", "ann"), ("cookie", "a=1; Session=s=2; b=3"), ("Host", "Shop.Example:8443")];
        let input = RequestVars {
            target: "/a%20b?q=1&User=bob",
            path: "/a b",
            query: "q=1&User=bob",
            host: "Shop.Example:8443",
            client: "10.0.0.1",
            secure: true,
            pass_scheme: "https",
            best_host: "shop.example",
            method: "GET",
            headers: &headers,
            captures: &["/a b".to_string(), "b".to_string()],
        };
        String::from_utf8(Template::parse(expr).unwrap().material(&input)).unwrap()
    }

    #[test]
    fn variables_have_the_values_nginx_gives_them() {
        for (expr, want) in [
            ("$request_uri", "/a%20b?q=1&User=bob"),
            ("$uri", "/a b"),
            ("$args", "q=1&User=bob"),
            ("$arg_user", "bob"),
            ("$arg_none", ""),
            ("$1-$10-${1}0-$2", "b-b0-b0-"),
            ("$host", "shop.example"),
            ("$http_host", "Shop.Example:8443"),
            ("$http_x_user", "ann"),
            ("$cookie_session", "s=2"),
            ("$scheme://$host$uri", "https://shop.example/a b"),
            ("${request_method}_x", "GET_x"),
            (" $remote_addr ", "10.0.0.1"),
            ("fixed", "fixed"),
            ("$pass_access_scheme://$best_http_host?rd=$escaped_request_uri", "https://shop.example?rd=%2Fa%2520b%3Fq%3D1%26User%3Dbob"),
        ] {
            assert_eq!(value(expr), want, "{expr}");
        }
    }

    #[test]
    fn what_is_not_known_is_an_error() {
        for (expr, names) in
            [("$geoip_city", "$geoip_city"), ("$uri$ssl_client_s_dn", "$ssl_client_s_dn"), ("$", "$"), ("${uri", "${uri"), ("", "nothing")]
        {
            assert!(Template::parse(expr).unwrap_err().contains(names), "{expr}");
        }
    }

    #[test]
    fn an_ipv6_host_keeps_its_address() {
        assert_eq!((host_name("[::1]:80"), host_name("[::1]"), host_name("a:1"), host_name("a")), ("[::1]", "[::1]", "a", "a"));
    }
}
