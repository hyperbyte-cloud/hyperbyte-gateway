//! `auth-tls-secret`: clients that have to show a certificate.
//!
//! The handshake only asks for it. It is checked for each request, against the CAs of the host
//! that the request is for: what a connection was opened for says nothing about what is asked
//! over it, and CAs may have changed since.

use openssl::nid::Nid;
use openssl::ssl::{NameType, SslRef, SslVerifyMode};
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::verify::X509VerifyParam;
use openssl::x509::{X509NameRef, X509PurposeId, X509Ref, X509StoreContext, X509VerifyResult, X509};
use regex::Regex;
use std::sync::{Arc, LazyLock, Mutex};

/// `auth-tls-verify-client`; `off` is no [`ClientAuth`] at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    On,
    /// None will do, a bad one will not.
    Optional,
    /// The CA is for the backend to judge.
    OptionalNoCa,
}

/// What a host asks of its clients.
pub struct ClientAuth {
    pub mode: Mode,
    pub cas: Vec<X509>,
    store: X509Store,
    /// `auth-tls-match-cn`, against the whole subject.
    pub subject: Option<Regex>,
    /// `auth-tls-error-page`.
    pub error_page: Option<String>,
    /// `auth-tls-pass-certificate-to-upstream`.
    pub pass_certificate: bool,
}

/// What is known of a client's certificate, as the backend is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// `SUCCESS`, `NONE` or `FAILED:` and why.
    pub verify: String,
    pub subject: String,
    pub issuer: String,
    /// The certificate, URL-encoded PEM.
    pub pem: Option<String>,
}

/// A connection's certificate, and what the last host made of it.
pub struct ClientCert {
    /// What the connection was opened for.
    pub sni: String,
    leaf: Option<X509>,
    chain: Vec<X509>,
    judged: Mutex<Option<(Arc<ClientAuth>, Judgement)>>,
}

type Judgement = Result<Arc<Shown>, Refusal>;

impl ClientCert {
    pub fn of(ssl: &SslRef) -> Self {
        Self {
            sni: ssl.servername(NameType::HOST_NAME).unwrap_or("").to_string(),
            leaf: ssl.peer_certificate(),
            chain: ssl.peer_cert_chain().map(|chain| chain.iter().map(|cert| cert.to_owned()).collect()).unwrap_or_default(),
            judged: Mutex::new(None),
        }
    }

    /// Checking a signature takes a while, and most requests on a connection are for one host.
    pub fn judge(&self, auth: &Arc<ClientAuth>, sni_is_ours: bool) -> Judgement {
        if !sni_is_ours {
            return Err(Refusal::Misdirected);
        }
        let mut judged = self.judged.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, known)) = judged.as_ref().filter(|(by, _)| Arc::ptr_eq(by, auth)) {
            return known.clone();
        }
        let fresh = auth.judge(true, self.leaf.as_deref(), &self.chain).map(Arc::new);
        *judged = Some((Arc::clone(auth), fresh.clone()));
        fresh
    }
}

/// Why a request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No certificate, or one that is not good. nginx has 495 and 496 for it and says 400.
    Certificate,
    /// A good one of somebody else.
    Subject,
    /// The connection was opened for another host, where nobody was asked for this
    /// certificate. A new connection will do.
    Misdirected,
    /// Nobody can be checked.
    Broken,
}

impl Refusal {
    pub fn answer(self) -> (u16, &'static str) {
        match self {
            Self::Certificate => (400, "no acceptable client certificate was sent\n"),
            Self::Subject => (403, "client certificate unauthorized\n"),
            Self::Misdirected => (421, "misdirected request\n"),
            Self::Broken => (403, "forbidden\n"),
        }
    }
}

/// The headers that tell a backend of the client's certificate. While a host has anything to do
/// with them, a client's own copies are dropped.
pub const HEADERS: [&str; 4] = ["ssl-client-verify", "ssl-client-subject-dn", "ssl-client-issuer-dn", "ssl-client-cert"];

impl Shown {
    pub fn nobody() -> Arc<Self> {
        static NOBODY: LazyLock<Arc<Shown>> =
            LazyLock::new(|| Arc::new(Shown { verify: "NONE".into(), subject: String::new(), issuer: String::new(), pem: None }));
        Arc::clone(&NOBODY)
    }

    /// In the order of [`HEADERS`], without the empty ones.
    pub fn values(&self) -> impl Iterator<Item = (usize, &str)> {
        let values = [self.verify.as_str(), &self.subject, &self.issuer, self.pem.as_deref().unwrap_or("")];
        values.into_iter().enumerate().filter(|(_, value)| !value.is_empty())
    }
}

impl ClientAuth {
    /// `ca`: one or more certificates, PEM. `depth`: how many CAs may stand between.
    pub fn new(mode: Mode, ca: &[u8], depth: u32) -> Result<Self, String> {
        let cas = X509::stack_from_pem(ca).map_err(|e| e.to_string())?;
        if cas.is_empty() {
            return Err("no certificate in ca.crt".into());
        }
        let build = || -> Result<X509Store, openssl::error::ErrorStack> {
            let mut store = X509StoreBuilder::new()?;
            for ca in &cas {
                store.add_cert(ca.clone())?;
            }
            let mut param = X509VerifyParam::new()?;
            param.set_depth(i32::try_from(depth).unwrap_or(i32::MAX));
            param.set_purpose(X509PurposeId::SSL_CLIENT)?;
            store.set_param(&param)?;
            Ok(store.build())
        };
        let store = build().map_err(|e| e.to_string())?;
        Ok(Self { mode, cas, store, subject: None, error_page: None, pass_certificate: false })
    }

    /// Judge the client. `sni_is_ours`: the connection was opened for this host.
    pub fn judge(&self, sni_is_ours: bool, leaf: Option<&X509Ref>, chain: &[X509]) -> Result<Shown, Refusal> {
        if !sni_is_ours {
            return Err(Refusal::Misdirected);
        }
        let shown = match leaf {
            None => Shown { verify: "NONE".into(), subject: String::new(), issuer: String::new(), pem: None },
            Some(leaf) => {
                let result = self.verify(leaf, chain);
                let good = result == X509VerifyResult::OK;
                if !good && !(self.mode == Mode::OptionalNoCa && only_the_ca_is_unknown(result)) {
                    return Err(Refusal::Certificate);
                }
                Shown {
                    verify: if good { "SUCCESS".into() } else { format!("FAILED:{}", result.error_string()) },
                    subject: distinguished_name(leaf.subject_name()),
                    issuer: distinguished_name(leaf.issuer_name()),
                    pem: self.pass_certificate.then(|| crate::template::escape_component(&pem(leaf))),
                }
            }
        };
        if self.mode == Mode::On && leaf.is_none() {
            return Err(Refusal::Certificate);
        }
        if self.subject.as_ref().is_some_and(|wanted| !wanted.is_match(&shown.subject)) {
            return Err(Refusal::Subject);
        }
        Ok(shown)
    }

    fn verify(&self, leaf: &X509Ref, chain: &[X509]) -> X509VerifyResult {
        let run = || -> Result<X509VerifyResult, openssl::error::ErrorStack> {
            let mut between = openssl::stack::Stack::new()?;
            for cert in chain {
                between.push(cert.clone())?;
            }
            X509StoreContext::new()?.init(&self.store, leaf, &between, |context| {
                // The error is set whether or not this says that there is one.
                Ok(if context.verify_cert()? { X509VerifyResult::OK } else { context.error() })
            })
        };
        // Whatever cannot be checked is not good.
        run().unwrap_or(X509VerifyResult::APPLICATION_VERIFICATION)
    }

    /// Ask for a certificate during the handshake, and accept any for now.
    pub fn ask(&self, ssl: &mut SslRef) {
        ssl.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        for ca in &self.cas {
            let _ = ssl.add_client_ca(ca);
        }
        // A resumed session has the client's certificate but not those between it and the CA.
        let _ = ssl.set_num_tickets(0);
    }
}

/// nginx's `ngx_ssl_verify_error_optional`.
fn only_the_ca_is_unknown(result: X509VerifyResult) -> bool {
    // DEPTH_ZERO_SELF_SIGNED_CERT, SELF_SIGNED_CERT_IN_CHAIN, UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
    // UNABLE_TO_VERIFY_LEAF_SIGNATURE, CERT_UNTRUSTED
    [18, 19, 20, 21, 27].contains(&result.as_raw())
}

fn pem(cert: &X509Ref) -> String {
    cert.to_pem().ok().and_then(|pem| String::from_utf8(pem).ok()).unwrap_or_default()
}

/// A name as RFC 2253 writes it, which is how nginx gives it to backends: the most specific
/// part first, `CN=ann,O=Example`.
pub fn distinguished_name(name: &X509NameRef) -> String {
    let mut parts: Vec<String> = name
        .entries()
        .map(|entry| {
            let kind = match entry.object().nid() {
                Nid::UNDEF => entry.object().to_string(),
                nid => nid.short_name().unwrap_or("?").to_string(),
            };
            let value = entry.data().to_string().unwrap_or_default();
            format!("{kind}={}", escape_value(&value))
        })
        .collect();
    parts.reverse();
    parts.join(",")
}

fn escape_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let last = value.len().saturating_sub(1);
    for (at, byte) in value.bytes().enumerate() {
        match byte {
            b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';' => out.extend(['\\', char::from(byte)]),
            b' ' if at == 0 || at == last => out.push_str("\\ "),
            b'#' if at == 0 => out.push_str("\\#"),
            // No line break or other surprise may reach a header.
            0x20..=0x7e => out.push(char::from(byte)),
            _ => out.push_str(&format!("\\{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::pkey::{PKey, Private};
    use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage};
    use openssl::x509::{X509Builder, X509NameBuilder};

    struct Issued {
        cert: X509,
        key: PKey<Private>,
    }

    fn issue(name: &[(&str, &str)], by: Option<&Issued>, ca: bool, usage: Option<&str>, days: i64) -> Issued {
        let key = PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        for (kind, value) in name {
            subject.append_entry_by_text(kind, value).unwrap();
        }
        let subject = subject.build();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(rand()).unwrap().to_asn1_integer().unwrap()).unwrap();
        b.set_subject_name(&subject).unwrap();
        b.set_issuer_name(by.map_or(&subject, |by| by.cert.subject_name())).unwrap();
        b.set_not_before(&Asn1Time::from_unix(now - 10 * 86_400).unwrap()).unwrap();
        b.set_not_after(&Asn1Time::from_unix(now + days * 86_400).unwrap()).unwrap();
        b.set_pubkey(&key).unwrap();
        let mut basic = BasicConstraints::new();
        if ca {
            basic.ca();
        }
        b.append_extension(basic.critical().build().unwrap()).unwrap();
        match usage {
            Some("server") => b.append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap()).unwrap(),
            Some(_) => b.append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap()).unwrap(),
            None => {}
        }
        b.sign(by.map_or(&key, |by| &by.key), MessageDigest::sha256()).unwrap();
        Issued { cert: b.build(), key }
    }

    fn rand() -> u32 {
        let mut bytes = [0; 4];
        openssl::rand::rand_bytes(&mut bytes).unwrap();
        u32::from_be_bytes(bytes) >> 1
    }

    fn auth(mode: Mode, ca: &Issued, depth: u32) -> ClientAuth {
        ClientAuth::new(mode, &ca.cert.to_pem().unwrap(), depth).unwrap()
    }

    #[test]
    fn only_a_good_certificate_of_the_right_ca_gets_in() {
        let ca = issue(&[("CN", "ca")], None, true, None, 10);
        let other_ca = issue(&[("CN", "ca")], None, true, None, 10);
        let good = issue(&[("O", "Example, Inc."), ("CN", "ann")], Some(&ca), false, Some("client"), 10);
        let bad = [
            ("of another CA with the same name", issue(&[("CN", "ann")], Some(&other_ca), false, None, 10)),
            ("signed by itself", issue(&[("CN", "ann")], None, false, None, 10)),
            ("expired", issue(&[("CN", "ann")], Some(&ca), false, None, -1)),
            ("for servers", issue(&[("CN", "ann")], Some(&ca), false, Some("server"), 10)),
            ("signed by a client", issue(&[("CN", "eve")], Some(&good), false, None, 10)),
        ];
        for mode in [Mode::On, Mode::Optional, Mode::OptionalNoCa] {
            let auth = auth(mode, &ca, 1);
            let shown = auth.judge(true, Some(&good.cert), &[]).unwrap();
            assert_eq!((shown.verify.as_str(), shown.pem), ("SUCCESS", None));
            assert_eq!((shown.subject.as_str(), shown.issuer.as_str()), ("CN=ann,O=Example\\, Inc.", "CN=ca"));
            for (what, cert) in &bad {
                // The client may send its forged issuer along.
                let got = auth.judge(true, Some(&cert.cert), std::slice::from_ref(&good.cert));
                let unknown_ca = ["of another CA with the same name", "signed by itself"].contains(what);
                match got {
                    Err(refusal) => {
                        assert!(refusal == Refusal::Certificate && !(mode == Mode::OptionalNoCa && *what == "signed by itself"))
                    }
                    Ok(shown) => assert!(
                        mode == Mode::OptionalNoCa && unknown_ca && shown.verify.starts_with("FAILED:"),
                        "{mode:?} {what}: {shown:?}"
                    ),
                }
            }
            match auth.judge(true, None, &[]) {
                Err(refusal) => assert_eq!((mode, refusal), (Mode::On, Refusal::Certificate)),
                Ok(shown) => assert!(mode != Mode::On && shown.verify == "NONE"),
            }
            assert_eq!(auth.judge(false, Some(&good.cert), &[]), Err(Refusal::Misdirected), "a connection for another host");
        }
    }

    #[test]
    fn certificates_between_count_up_to_the_depth() {
        let root = issue(&[("CN", "root")], None, true, None, 10);
        let middle = issue(&[("CN", "middle")], Some(&root), true, None, 10);
        let ann = issue(&[("CN", "ann")], Some(&middle), false, None, 10);
        let judge = |depth, chain: &[X509]| auth(Mode::On, &root, depth).judge(true, Some(&ann.cert), chain).is_ok();
        assert!(judge(2, std::slice::from_ref(&middle.cert)));
        assert!(!judge(2, &[]), "without the one between");
        assert!(!judge(0, std::slice::from_ref(&middle.cert)), "too deep");
    }

    #[test]
    fn the_subject_can_be_asked_for() {
        let ca = issue(&[("CN", "ca")], None, true, None, 10);
        let mut auth = auth(Mode::Optional, &ca, 1);
        auth.subject = Some(Regex::new("CN=(ann|bob)").unwrap());
        auth.pass_certificate = true;
        let ann = issue(&[("CN", "ann")], Some(&ca), false, None, 10);
        let pem = auth.judge(true, Some(&ann.cert), &[]).unwrap().pem.unwrap();
        assert!(pem.starts_with("-----BEGIN%20CERTIFICATE-----%0A") && !pem.contains('\n'), "{pem}");
        let eve = issue(&[("CN", "eve")], Some(&ca), false, None, 10);
        assert_eq!(auth.judge(true, Some(&eve.cert), &[]), Err(Refusal::Subject));
        assert_eq!(auth.judge(true, None, &[]), Err(Refusal::Subject), "nobody is not ann");
    }

    #[test]
    fn a_name_cannot_break_out_of_its_header() {
        let odd = issue(&[("CN", " a\r\nX-Evil: 1,CN=\"admin\" "), ("O", "Zoë")], None, false, None, 10);
        let name = distinguished_name(odd.cert.subject_name());
        assert_eq!(name, "O=Zo\\C3\\AB,CN=\\ a\\0D\\0AX-Evil: 1\\,CN=\\\"admin\\\"\\ ");
    }

    #[test]
    fn a_secret_without_a_certificate_is_an_error() {
        assert!(ClientAuth::new(Mode::On, b"", 1).is_err());
        assert!(ClientAuth::new(Mode::On, b"nonsense", 1).is_err());
    }
}
