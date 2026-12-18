//! Just enough of a TLS ClientHello to route a connection before the handshake: the ALPN
//! protocols it offers and its SNI. The bytes are peeked, never consumed, so the
//! handshake later reads them again (ours, or Pingora's for HTTP/2).

/// What routing needs from a ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Hello {
    /// ALPN lists `h2`.
    pub offers_h2: bool,
    /// The `server_name` (host_name) extension, if sent.
    pub sni: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Parse {
    /// More bytes are needed.
    Incomplete,
    /// Not a TLS ClientHello (or a malformed one): let the TLS handshake reject it.
    NotTls,
    Hello(Hello),
}

/// The largest ClientHello we wait for. Real ones are under 2 KiB, a few KiB with
/// post-quantum key shares.
pub(super) const MAX_HELLO: usize = 64 * 1024;

const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const EXT_ALPN: u16 = 16;

/// Parse the ClientHello at the start of `buf`, reassembling it across TLS records.
pub(super) fn parse(buf: &[u8]) -> Parse {
    let mut handshake = Vec::new();
    let mut at = 0;
    loop {
        if handshake.len() >= 4 {
            let len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if handshake[0] != CLIENT_HELLO || len + 4 > MAX_HELLO {
                return Parse::NotTls;
            }
            if handshake.len() >= len + 4 {
                return match hello_body(&handshake[4..4 + len]) {
                    Some(h) => Parse::Hello(h),
                    None => Parse::NotTls,
                };
            }
        }
        let Some(header) = buf.get(at..at + 5) else {
            return if buf.len() > MAX_HELLO { Parse::NotTls } else { Parse::Incomplete };
        };
        if header[0] != HANDSHAKE || header[1] != 3 {
            return Parse::NotTls;
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len == 0 || len > 16 * 1024 + 2048 {
            return Parse::NotTls;
        }
        let Some(body) = buf.get(at + 5..at + 5 + len) else {
            return Parse::Incomplete;
        };
        handshake.extend_from_slice(body);
        at += 5 + len;
    }
}

/// A bounds-checked cursor over the ClientHello body.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| b[0] as usize)
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n)
    }
}

fn hello_body(body: &[u8]) -> Option<Hello> {
    let mut c = Cursor(body);
    c.take(2 + 32)?; // legacy version, random
    c.vec8()?; // session id
    c.vec16()?; // cipher suites
    c.vec8()?; // compression methods
    let mut hello = Hello { offers_h2: false, sni: None };
    if c.0.is_empty() {
        return Some(hello); // no extensions
    }
    let mut exts = Cursor(c.vec16()?);
    while !exts.0.is_empty() {
        let kind = exts.u16()? as u16;
        let mut data = Cursor(exts.vec16()?);
        match kind {
            EXT_ALPN => {
                let mut list = Cursor(data.vec16()?);
                while !list.0.is_empty() {
                    if list.vec8()? == b"h2" {
                        hello.offers_h2 = true;
                    }
                }
            }
            EXT_SERVER_NAME => {
                let mut list = Cursor(data.vec16()?);
                while !list.0.is_empty() {
                    let name_type = list.u8()?;
                    let name = list.vec16()?;
                    if name_type == 0 {
                        hello.sni = std::str::from_utf8(name).ok().map(str::to_ascii_lowercase);
                    }
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};

    /// The first bytes a real OpenSSL client sends with this ALPN list and SNI.
    fn client_hello(alpn: Option<&[u8]>, sni: Option<&str>) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let alpn = alpn.map(<[u8]>::to_vec);
        let sni = sni.map(str::to_string);
        let client = std::thread::spawn(move || {
            use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
            let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
            b.set_verify(SslVerifyMode::NONE);
            if let Some(alpn) = &alpn {
                b.set_alpn_protos(alpn).unwrap();
            }
            let mut config = b.build().configure().unwrap();
            config.set_use_server_name_indication(sni.is_some());
            config.set_verify_hostname(false);
            let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let _ = config.connect(sni.as_deref().unwrap_or("ignored"), tcp);
        });
        let (mut sock, _) = listener.accept().unwrap();
        let mut out = Vec::new();
        let mut tmp = [0u8; 4096];
        while parse(&out) == Parse::Incomplete {
            let n = sock.read(&mut tmp).unwrap();
            assert!(n > 0, "client closed early");
            out.extend_from_slice(&tmp[..n]);
        }
        drop(sock);
        let _ = client.join();
        out
    }

    #[test]
    fn alpn_offering_h2_is_found() {
        let hello = client_hello(Some(b"\x02h2\x08http/1.1"), Some("example.com"));
        let Parse::Hello(h) = parse(&hello) else { panic!("not parsed") };
        assert!(h.offers_h2);
        assert_eq!(h.sni.as_deref(), Some("example.com"));
    }

    #[test]
    fn http1_only_and_no_alpn_do_not_offer_h2() {
        let Parse::Hello(h) = parse(&client_hello(Some(b"\x08http/1.1"), Some("a.example"))) else { panic!() };
        assert!(!h.offers_h2);
        let Parse::Hello(h) = parse(&client_hello(None, Some("a.example"))) else { panic!() };
        assert!(!h.offers_h2);
    }

    #[test]
    fn a_hello_without_sni_has_none() {
        let Parse::Hello(h) = parse(&client_hello(Some(b"\x02h2"), None)) else { panic!() };
        assert!(h.offers_h2);
        assert_eq!(h.sni, None);
    }

    #[test]
    fn partial_hellos_wait_and_other_bytes_are_not_tls() {
        let hello = client_hello(Some(b"\x02h2"), Some("example.com"));
        for cut in [0, 1, 4, 5, 20, hello.len() - 1] {
            assert_eq!(parse(&hello[..cut]), Parse::Incomplete, "cut at {cut}");
        }
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), Parse::NotTls);
        // A ClientHello whose session-ID length runs past the message.
        let mut bad = hello.clone();
        bad[5 + 4 + 2 + 32] = 0xff;
        assert_eq!(parse(&bad), Parse::NotTls);
    }

    #[test]
    fn no_corruption_or_truncation_panics() {
        let hello = client_hello(Some(b"\x02h2\x08http/1.1"), Some("example.com"));
        for i in 0..hello.len() {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut bad = hello.clone();
                bad[i] ^= flip;
                let _ = parse(&bad);
            }
            let _ = parse(&hello[..i]);
        }
    }
}
