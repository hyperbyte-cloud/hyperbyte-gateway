//! Who a request is from, when proxies stand between the client and the gateway.
//!
//! As ingress-nginx does it (nginx's realip module with `real_ip_recursive on`), with one
//! difference: it takes `X-Forwarded-Proto`, `-Host` and `-Port` from anyone, this gateway
//! only from the proxies it trusts.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ipnet::IpNet;

/// The settings, from the ConfigMap.
#[derive(Debug, Clone)]
pub struct RealIp {
    /// `use-forwarded-headers`: believe what a trusted proxy says about the client.
    pub forwarded_headers: bool,
    /// `enable-real-ip`: believe it about the address only.
    pub real_ip: bool,
    /// `use-proxy-protocol`: every connection starts with a PROXY header.
    pub proxy_protocol: bool,
    /// `proxy-real-ip-cidr`: whom to believe. All of IPv4 unless set, as on ingress-nginx.
    pub trusted: Vec<IpNet>,
    /// `forwarded-for-header`.
    pub header: String,
    /// `compute-full-forwarded-for`: add to the client's `X-Forwarded-For`, do not replace it.
    pub compute_full: bool,
    /// `generate-request-id`.
    pub request_ids: bool,
}

impl Default for RealIp {
    fn default() -> Self {
        Self {
            forwarded_headers: false,
            real_ip: false,
            proxy_protocol: false,
            trusted: vec![IpNet::new_assert(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)],
            header: "X-Forwarded-For".into(),
            compute_full: false,
            request_ids: true,
        }
    }
}

/// The connection a request came over.
#[derive(Debug, Clone, Copy)]
pub struct Via {
    /// The other end, or whom a trusted one named in its PROXY header.
    pub peer: IpAddr,
    pub tls: bool,
    /// The port that the PROXY header says the client connected to.
    pub port: Option<u16>,
}

/// What the backend is told, and allow lists and limits go by.
#[derive(Debug, PartialEq, Eq)]
pub struct Origin {
    pub ip: IpAddr,
    /// How the client came, which is not how the last proxy did.
    pub scheme: Cow<'static, str>,
    pub port: Cow<'static, str>,
    /// The host the client asked a proxy for, if that is known.
    pub host: Option<String>,
    /// `X-Forwarded-For`, if it is more than `ip`.
    pub forwarded_for: Option<String>,
    /// What the client, or the last proxy, sent under these names.
    pub original_for: Option<String>,
    pub original_host: Option<String>,
}

impl RealIp {
    pub fn trusts(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.trusted.iter().any(|net| net.contains(&ip))
    }

    /// `header` gives the client's value of a header, several joined with commas.
    pub fn origin(&self, via: Via, https_port: u16, header: impl Fn(&str) -> Option<String>) -> Origin {
        let header = |name: &str| header(name).filter(|value| !value.is_empty());
        let trusted = (self.forwarded_headers || self.real_ip || self.proxy_protocol) && self.trusts(via.peer);
        let believed = trusted && self.forwarded_headers;
        let told = |name: &str| if believed { header(name).map(Cow::Owned) } else { None };

        let original_for = header(&self.header);
        let ip = match &original_for {
            Some(list) if believed || trusted && self.real_ip && !self.proxy_protocol => self.client_in(list, via.peer),
            _ => via.peer,
        };
        let secure = via.tls || via.port == Some(443);
        let scheme = told("x-forwarded-proto").unwrap_or(Cow::Borrowed(if secure { "https" } else { "http" }));
        let port = told("x-forwarded-port").unwrap_or_else(|| match via.port.or(via.tls.then_some(https_port)) {
            None => "80".into(),
            Some(443) => "443".into(),
            Some(port) => port.to_string().into(),
        });
        let original_host = header("x-forwarded-host");
        let host = original_host.as_deref().filter(|_| believed).and_then(first).map(str::to_string);
        let forwarded_for = if self.forwarded_headers && self.compute_full {
            Some(match header("x-forwarded-for") {
                Some(list) if trusted => format!("{list}, {}", via.peer),
                Some(_) => ip.to_string(),
                None => via.peer.to_string(),
            })
        } else {
            None
        };
        Origin { ip, scheme, port, host, forwarded_for, original_for, original_host }
    }

    /// Each proxy adds the address it was called from. Go back through them for as long as
    /// they are trusted; what comes before one that is not, anybody may have written.
    fn client_in(&self, list: &str, peer: IpAddr) -> IpAddr {
        let mut client = peer;
        for entry in list.rsplit(',').map(str::trim).filter(|entry| !entry.is_empty()) {
            let Some(ip) = address(entry) else { break };
            client = ip;
            if !self.trusts(ip) {
                break;
            }
        }
        client
    }
}

fn first(list: &str) -> Option<&str> {
    list.split(',').next().map(str::trim).filter(|first| !first.is_empty())
}

/// An address, with or without a port.
fn address(text: &str) -> Option<IpAddr> {
    let ip = text.parse::<IpAddr>().ok().or_else(|| Some(text.parse::<SocketAddr>().ok()?.ip()));
    ip.or_else(|| text.strip_prefix('[')?.strip_suffix(']')?.parse().ok()).map(|ip| ip.to_canonical())
}

/// 32 hexadecimal digits, as nginx's `$request_id`. To tell requests apart, not to keep a secret.
#[derive(Debug, Clone, Copy)]
pub struct RequestId([u8; 32]);

impl RequestId {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

pub fn request_id() -> RequestId {
    use std::cell::Cell;
    use std::hash::{BuildHasher, Hasher};
    // Seeded once per thread from the keys the standard library draws from the system.
    let seed = || std::collections::hash_map::RandomState::new().build_hasher().finish();
    thread_local!(static STATE: Cell<(u64, u64)> = const { Cell::new((0, 0)) });
    let (a, b) = STATE.with(|state| {
        let (mut a, mut b) = state.get();
        if (a, b) == (0, 0) {
            (a, b) = (seed(), seed() | 1);
        }
        // SplitMix64, twice: each half walks its own way.
        a = a.wrapping_add(0x9e37_79b9_7f4a_7c15);
        b = b.wrapping_add(0xd1b5_4a32_d192_ed03);
        state.set((a, b));
        (a, b)
    });
    let mut out = [0; 32];
    let bytes = [crate::plan::mix(a).to_be_bytes(), crate::plan::mix(b).to_be_bytes()];
    for (pair, byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes.as_flattened()) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 15)];
    }
    RequestId(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(change: impl Fn(&mut RealIp), trusted: &[&str]) -> RealIp {
        let mut real = RealIp::default();
        if !trusted.is_empty() {
            real.trusted = trusted.iter().map(|net| net.parse().unwrap()).collect();
        }
        change(&mut real);
        real
    }

    fn ask(real: &RealIp, via: Via, headers: &[(&str, &str)]) -> Origin {
        real.origin(via, 443, |name| headers.iter().find(|(have, _)| have.eq_ignore_ascii_case(name)).map(|(_, value)| value.to_string()))
    }

    fn from(peer: &str) -> Via {
        Via { peer: peer.parse().unwrap(), tls: false, port: None }
    }

    #[test]
    fn nobody_is_believed_unless_told_to() {
        let headers =
            [("X-Forwarded-For", "6.6.6.6"), ("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "evil"), ("X-Forwarded-Port", "1")];
        for real in [RealIp::default(), settings(|r| r.compute_full = true, &[])] {
            let got = ask(&real, from("10.0.0.1"), &headers);
            assert_eq!((got.ip.to_string().as_str(), &*got.scheme, &*got.port, got.host.as_deref()), ("10.0.0.1", "http", "80", None));
            assert_eq!(got.forwarded_for, None, "the address itself");
            assert_eq!((got.original_for.as_deref(), got.original_host.as_deref()), (Some("6.6.6.6"), Some("evil")));
        }
    }

    /// The whole point: a client can write what it likes in front, and it makes no difference.
    #[test]
    fn the_client_is_the_last_one_that_is_not_a_trusted_proxy() {
        let real = settings(|r| r.forwarded_headers = true, &["10.0.0.0/8", "fd00::/8"]);
        for (peer, list, client) in [
            ("10.0.0.1", "203.0.113.7", "203.0.113.7"),
            ("10.0.0.1", "6.6.6.6, 203.0.113.7", "203.0.113.7"),
            ("10.0.0.1", "127.0.0.1,10.1.1.1, 203.0.113.7 , 10.0.0.9", "203.0.113.7"),
            ("10.0.0.1", "10.0.0.7, 10.0.0.8", "10.0.0.7"),
            ("10.0.0.1", "203.0.113.7:51234", "203.0.113.7"),
            ("10.0.0.1", "[2001:db8::1]:443", "2001:db8::1"),
            ("10.0.0.1", "2001:db8::1", "2001:db8::1"),
            ("10.0.0.1", "::ffff:203.0.113.7", "203.0.113.7"),
            ("fd00::1", "203.0.113.7", "203.0.113.7"),
            // What cannot be read ends the search where it was.
            ("10.0.0.1", "203.0.113.7, unknown", "10.0.0.1"),
            ("10.0.0.1", "203.0.113.7, unknown, 10.0.0.9", "10.0.0.9"),
            ("10.0.0.1", ", ,", "10.0.0.1"),
            // Not from a proxy at all.
            ("198.51.100.1", "10.0.0.7", "198.51.100.1"),
        ] {
            assert_eq!(ask(&real, from(peer), &[("X-Forwarded-For", list)]).ip.to_string(), client, "{peer}: {list}");
        }
        // The default trusts all of IPv4, so the first entry counts, whoever wrote it.
        let everyone = settings(|r| r.forwarded_headers = true, &[]);
        assert_eq!(ask(&everyone, from("198.51.100.1"), &[("X-Forwarded-For", "1.1.1.1, 2.2.2.2")]).ip.to_string(), "1.1.1.1");
    }

    #[test]
    fn a_trusted_proxy_also_knows_scheme_host_and_port() {
        let real = settings(|r| r.forwarded_headers = true, &["10.0.0.0/8"]);
        let headers = [("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "shop.example, inner"), ("X-Forwarded-Port", "8443")];
        let told = ask(&real, from("10.0.0.1"), &headers);
        assert_eq!((&*told.scheme, told.host.as_deref(), &*told.port), ("https", Some("shop.example"), "8443"));
        let stranger = ask(&real, from("198.51.100.1"), &headers);
        assert_eq!((&*stranger.scheme, stranger.host.as_deref(), &*stranger.port), ("http", None, "80"));
        // With enable-real-ip alone, the address is all that is taken.
        let address = settings(|r| r.real_ip = true, &["10.0.0.0/8"]);
        let got = ask(&address, from("10.0.0.1"), &[("X-Forwarded-For", "203.0.113.7"), headers[0]]);
        assert_eq!((got.ip.to_string().as_str(), &*got.scheme), ("203.0.113.7", "http"));
    }

    #[test]
    fn the_whole_list_can_be_passed_on() {
        let real = settings(|r| (r.forwarded_headers, r.compute_full) = (true, true), &["10.0.0.0/8"]);
        let list = |peer: &str, headers: &[(&str, &str)]| ask(&real, from(peer), headers).forwarded_for.unwrap();
        assert_eq!(list("10.0.0.1", &[("X-Forwarded-For", "203.0.113.7, 10.0.0.9")]), "203.0.113.7, 10.0.0.9, 10.0.0.1");
        assert_eq!(list("10.0.0.1", &[]), "10.0.0.1");
        assert_eq!(list("198.51.100.1", &[("X-Forwarded-For", "6.6.6.6")]), "198.51.100.1", "a stranger's list is not extended");
    }

    #[test]
    fn another_header_can_name_the_client() {
        let real = settings(|r| (r.forwarded_headers, r.header) = (true, "CF-Connecting-IP".into()), &["10.0.0.0/8"]);
        let got = ask(&real, from("10.0.0.1"), &[("CF-Connecting-IP", "203.0.113.7"), ("X-Forwarded-For", "6.6.6.6")]);
        assert_eq!((got.ip.to_string().as_str(), got.original_for.as_deref()), ("203.0.113.7", Some("203.0.113.7")));
    }

    #[test]
    fn a_proxy_header_says_how_the_client_came() {
        let via = Via { port: Some(443), ..from("203.0.113.7") };
        let real = settings(|r| r.proxy_protocol = true, &["10.0.0.0/8"]);
        let got = ask(&real, via, &[("X-Forwarded-For", "6.6.6.6")]);
        assert_eq!((got.ip.to_string().as_str(), &*got.scheme, &*got.port), ("203.0.113.7", "https", "443"));
    }

    #[test]
    fn request_ids_differ() {
        let ids: std::collections::HashSet<String> = (0..10_000).map(|_| request_id().as_str().to_string()).collect();
        assert_eq!(ids.len(), 10_000);
        assert!(ids.iter().all(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())));
        let other = std::thread::spawn(request_id).join().unwrap();
        assert!(!ids.contains(other.as_str()));
    }
}
