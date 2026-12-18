//! The controller's private CA for the config channel to data planes.
//!
//! The CA lives in a Secret in the controller's namespace, so every controller replica
//! signs with the same key. Data planes receive only the CA certificate (public) and
//! use it to verify the controller; they authenticate themselves with a ServiceAccount
//! token, not a client certificate.

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509NameBuilder, X509};

/// Secret keys holding the CA, in the controller's namespace.
pub const CA_CERT_KEY: &str = "ca.crt";
pub const CA_KEY_KEY: &str = "ca.key";

pub struct Ca {
    cert: X509,
    key: PKey<Private>,
}

fn p256() -> anyhow::Result<PKey<Private>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}

fn serial() -> anyhow::Result<openssl::asn1::Asn1Integer> {
    let mut bn = BigNum::new()?;
    bn.rand(127, MsbOption::MAYBE_ZERO, false)?;
    Ok(bn.to_asn1_integer()?)
}

impl Ca {
    /// A new P-256 CA valid for ten years.
    pub fn generate() -> anyhow::Result<Ca> {
        let key = p256()?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_nid(Nid::COMMONNAME, "hyperbyte-gateway config CA")?;
        let name = name.build();
        let mut b = X509::builder()?;
        b.set_version(2)?;
        let serial = serial()?;
        b.set_serial_number(&serial)?;
        b.set_subject_name(&name)?;
        b.set_issuer_name(&name)?;
        b.set_pubkey(&key)?;
        b.set_not_before(&*Asn1Time::days_from_now(0)?)?;
        b.set_not_after(&*Asn1Time::days_from_now(3650)?)?;
        b.append_extension(BasicConstraints::new().critical().ca().pathlen(0).build()?)?;
        b.append_extension(KeyUsage::new().critical().key_cert_sign().crl_sign().build()?)?;
        b.sign(&key, MessageDigest::sha256())?;
        Ok(Ca { cert: b.build(), key })
    }

    pub fn from_pem(cert: &[u8], key: &[u8]) -> anyhow::Result<Ca> {
        Ok(Ca { cert: X509::from_pem(cert)?, key: PKey::private_key_from_pem(key)? })
    }

    pub fn cert_pem(&self) -> anyhow::Result<Vec<u8>> {
        Ok(self.cert.to_pem()?)
    }

    pub fn key_pem(&self) -> anyhow::Result<Vec<u8>> {
        Ok(self.key.private_key_to_pem_pkcs8()?)
    }

    /// A server certificate for `dns_names`, valid for a year, and its PKCS#8 key, both PEM.
    pub fn issue_server(&self, dns_names: &[String]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let key = p256()?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_nid(Nid::COMMONNAME, dns_names.first().map(String::as_str).unwrap_or("hyperbyte-gateway"))?;
        let mut b = X509::builder()?;
        b.set_version(2)?;
        let serial = serial()?;
        b.set_serial_number(&serial)?;
        b.set_subject_name(&name.build())?;
        b.set_issuer_name(self.cert.subject_name())?;
        b.set_pubkey(&key)?;
        b.set_not_before(&*Asn1Time::days_from_now(0)?)?;
        b.set_not_after(&*Asn1Time::days_from_now(365)?)?;
        b.append_extension(BasicConstraints::new().critical().build()?)?;
        b.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        b.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
        let mut san = SubjectAlternativeName::new();
        for dns in dns_names {
            san.dns(dns);
        }
        let san = san.build(&b.x509v3_context(Some(&self.cert), None))?;
        b.append_extension(san)?;
        b.sign(&self.key, MessageDigest::sha256())?;
        Ok((b.build().to_pem()?, key.private_key_to_pem_pkcs8()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_server_certificate_verifies_against_the_ca_and_names_the_service() {
        let ca = Ca::generate().unwrap();
        let (chain, key) = ca.issue_server(&["hyperbyte-gateway-config.hyperbyte-gateway.svc".into()]).unwrap();
        let leaf = X509::from_pem(&chain).unwrap();
        assert!(PKey::private_key_from_pem(&key).is_ok());
        assert!(verifies(&ca.cert_pem().unwrap(), &leaf));
        let names: Vec<String> = leaf.subject_alt_names().unwrap().iter().filter_map(|n| n.dnsname().map(str::to_string)).collect();
        assert_eq!(names, ["hyperbyte-gateway-config.hyperbyte-gateway.svc"]);
        assert!(leaf.not_after() > Asn1Time::days_from_now(300).unwrap(), "lasts about a year");
    }

    #[test]
    fn a_ca_reloaded_from_pem_signs_certificates_the_original_verifies() {
        let ca = Ca::generate().unwrap();
        let again = Ca::from_pem(&ca.cert_pem().unwrap(), &ca.key_pem().unwrap()).unwrap();
        let (chain, _) = again.issue_server(&["x.svc".into()]).unwrap();
        assert!(verifies(&ca.cert_pem().unwrap(), &X509::from_pem(&chain).unwrap()));
    }

    #[test]
    fn another_ca_does_not_verify() {
        let (chain, _) = Ca::generate().unwrap().issue_server(&["x.svc".into()]).unwrap();
        let stranger = Ca::generate().unwrap();
        assert!(!verifies(&stranger.cert_pem().unwrap(), &X509::from_pem(&chain).unwrap()));
    }

    fn verifies(ca_pem: &[u8], leaf: &X509) -> bool {
        use openssl::stack::Stack;
        use openssl::x509::store::X509StoreBuilder;
        use openssl::x509::X509StoreContext;
        let mut store = X509StoreBuilder::new().unwrap();
        store.add_cert(X509::from_pem(ca_pem).unwrap()).unwrap();
        let store = store.build();
        let chain = Stack::new().unwrap();
        let mut ctx = X509StoreContext::new().unwrap();
        ctx.init(&store, leaf, &chain, |c| c.verify_cert()).unwrap()
    }
}
