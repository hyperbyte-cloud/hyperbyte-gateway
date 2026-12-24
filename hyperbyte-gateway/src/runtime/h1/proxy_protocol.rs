//! The PROXY protocol, versions 1 and 2: what a load balancer sends before anything else to
//! say whose connection it passes on.

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Parse {
    Incomplete,
    Invalid,
    Header {
        len: usize,
        /// The client, and the address it connected to. Unknown for a connection the balancer
        /// makes for itself, such as a health check.
        ends: Option<(SocketAddr, SocketAddr)>,
    },
}

const V2: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// A v1 line with its end.
const V1_MAX: usize = 107;
/// As nginx.
pub(super) const MAX: usize = 4096;

pub(super) fn parse(buf: &[u8]) -> Parse {
    let same = buf.iter().zip(V2).take_while(|(a, b)| a == b).count();
    if same == V2.len() {
        return v2(buf);
    }
    if same == buf.len() {
        return Parse::Incomplete;
    }
    v1(buf)
}

fn v1(buf: &[u8]) -> Parse {
    if !buf.iter().zip(b"PROXY ").all(|(a, b)| a == b) {
        return Parse::Invalid;
    }
    let Some(end) = buf.iter().take(V1_MAX).position(|b| *b == b'\n') else {
        return if buf.len() < V1_MAX { Parse::Incomplete } else { Parse::Invalid };
    };
    let Some(line) = buf[..end].strip_suffix(b"\r").and_then(|line| std::str::from_utf8(line).ok()) else {
        return Parse::Invalid;
    };
    let mut words = line.split(' ').skip(1);
    let family = words.next();
    let ends = match family {
        Some("UNKNOWN") => None,
        Some("TCP4" | "TCP6") => {
            let mut address = || words.next()?.parse::<IpAddr>().ok();
            let (Some(from), Some(to)) = (address(), address()) else { return Parse::Invalid };
            let mut port = || words.next()?.parse::<u16>().ok();
            let (Some(from_port), Some(to_port)) = (port(), port()) else { return Parse::Invalid };
            if words.next().is_some() || from.is_ipv4() != (family == Some("TCP4")) || from.is_ipv4() != to.is_ipv4() {
                return Parse::Invalid;
            }
            Some((SocketAddr::new(from, from_port), SocketAddr::new(to, to_port)))
        }
        _ => return Parse::Invalid,
    };
    Parse::Header { len: end + 1, ends }
}

fn v2(buf: &[u8]) -> Parse {
    let Some(fixed) = buf.get(..16) else { return Parse::Incomplete };
    let size = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
    let len = 16 + size;
    if fixed[12] >> 4 != 2 || len > MAX {
        return Parse::Invalid;
    }
    let Some(rest) = buf.get(16..len) else { return Parse::Incomplete };
    let port = |at: usize| Some(u16::from_be_bytes(rest.get(at..at + 2)?.try_into().ok()?));
    let ends = match (fixed[12] & 15, fixed[13] >> 4) {
        // LOCAL: the balancer's own.
        (0, _) => None,
        (1, 1) => {
            let ip = |at: usize| Some(IpAddr::from(<[u8; 4]>::try_from(rest.get(at..at + 4)?).ok()?));
            let read = || Some((SocketAddr::new(ip(0)?, port(8)?), SocketAddr::new(ip(4)?, port(10)?)));
            let Some(ends) = read() else { return Parse::Invalid };
            Some(ends)
        }
        (1, 2) => {
            let ip = |at: usize| Some(IpAddr::from(<[u8; 16]>::try_from(rest.get(at..at + 16)?).ok()?));
            let read = || Some((SocketAddr::new(ip(0)?, port(32)?), SocketAddr::new(ip(16)?, port(34)?)));
            let Some(ends) = read() else { return Parse::Invalid };
            Some(ends)
        }
        // Another kind of address, which says nothing here.
        (1, _) => None,
        _ => return Parse::Invalid,
    };
    Parse::Header { len, ends }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ends(from: &str, to: &str) -> Option<(SocketAddr, SocketAddr)> {
        Some((from.parse().unwrap(), to.parse().unwrap()))
    }

    #[test]
    fn both_versions_name_the_client() {
        let four = b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nGET /";
        assert_eq!(parse(four), Parse::Header { len: 43, ends: ends("203.0.113.7:51234", "10.0.0.1:443") });
        let six = b"PROXY TCP6 2001:db8::1 ::1 1 80\r\n";
        assert_eq!(parse(six), Parse::Header { len: six.len(), ends: ends("[2001:db8::1]:1", "[::1]:80") });
        let mut v2 = V2.to_vec();
        v2.extend([0x21, 0x11, 0, 15, 203, 0, 113, 7, 10, 0, 0, 1, 0xc8, 0x22, 1, 0xbb, 3, 0, 0]);
        v2.extend(b"GET /");
        assert_eq!(parse(&v2), Parse::Header { len: 31, ends: ends("203.0.113.7:51234", "10.0.0.1:443") });
        // Anything short of all of it waits for the rest.
        for whole in [&four[..43], &v2[..31]] {
            for n in 0..whole.len() {
                assert_eq!(parse(&whole[..n]), Parse::Incomplete, "{n} of {:?}", String::from_utf8_lossy(whole));
            }
        }
    }

    #[test]
    fn a_balancers_own_connection_names_nobody() {
        assert_eq!(parse(b"PROXY UNKNOWN\r\n"), Parse::Header { len: 15, ends: None });
        assert_eq!(parse(b"PROXY UNKNOWN ffff:: ffff:: 1 1\r\nx"), Parse::Header { len: 33, ends: None });
        assert_eq!(parse(&[&V2[..], &[0x20, 0, 0, 0]].concat()), Parse::Header { len: 16, ends: None });
    }

    /// Strangers' bytes, and the first thing read of them.
    #[test]
    fn no_bytes_upset_it() {
        let good = [b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nGET".to_vec(), {
            let mut v2 = V2.to_vec();
            v2.extend([0x21, 0x21, 0, 40]);
            v2.extend([7; 44]);
            v2
        }];
        let mut state = 1u64;
        let mut next = |n: usize| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            (crate::plan::mix(state) % n as u64) as usize
        };
        for _ in 0..200_000 {
            let mut bytes = good[next(2)].clone();
            for _ in 0..next(4) {
                let at = next(bytes.len());
                bytes[at] = next(256) as u8;
            }
            bytes.truncate(1 + next(bytes.len()));
            if let Parse::Header { len, .. } = parse(&bytes) {
                assert!(len <= bytes.len(), "{bytes:?}");
            }
        }
    }

    #[test]
    fn what_is_no_proxy_header_is_refused() {
        for bad in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"\x16\x03\x01\x02\x00",
            b"PROXY TCP4 203.0.113.7 10.0.0.1 51234\r\n",
            b"PROXY TCP4 2001:db8::1 ::1 1 2\r\n",
            b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443 more\r\n",
            b"PROXY TCP4 203.0.113.7 10.0.0.1 99999 443\r\n",
            b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\n",
            b"PROXY SCTP 1 2\r\n",
        ] {
            assert_eq!(parse(bad), Parse::Invalid, "{:?}", String::from_utf8_lossy(bad));
        }
        assert_eq!(parse(&[b'P'; 1]), Parse::Incomplete);
        assert_eq!(parse(&[&b"PROXY "[..], &[b'x'; 200]].concat()), Parse::Invalid);
        assert_eq!(parse(&[&V2[..], &[0x11, 0x11, 0, 12]].concat()), Parse::Invalid, "version 1 in a version 2 header");
        assert_eq!(parse(&[&V2[..], &[0x21, 0x11, 0xff, 0xff]].concat()), Parse::Invalid, "too long");
        assert_eq!(parse(&[&V2[..], &[0x21, 0x11, 0, 4, 1, 2, 3, 4]].concat()), Parse::Invalid, "too short for its addresses");
    }
}
