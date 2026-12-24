use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::listeners::TlsAccept;
use pingora::tls::ext;
use pingora::tls::ssl::{NameType, SslRef};

use crate::plan::Plan;

/// TLS for the fast engine: the certificate for each connection is chosen by SNI from the
/// current plan, and ALPN offers HTTP/1.1 only.
///
/// Clients that send no SNI get no certificate yet (OpenSSL does not run the servername
/// callback for them).
pub fn tls_acceptor(plan: Arc<ArcSwap<Plan>>) -> anyhow::Result<Arc<openssl::ssl::SslAcceptor>> {
    use openssl::ssl::{AlpnError, SniError, SslAcceptor, SslMethod};
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    // Take a whole record with one read, not its header first. `Conn` reads until OpenSSL has
    // nothing left, so what it holds is never forgotten.
    b.set_read_ahead(true);
    b.set_servername_callback(move |ssl, _alert| {
        let sni = ssl.servername(NameType::HOST_NAME).unwrap_or("").to_string();
        let plan = plan.load();
        let Some(cert) = plan.cert_for(&sni) else {
            return Err(SniError::ALERT_FATAL);
        };
        ssl.set_certificate(&cert.leaf).map_err(|_| SniError::ALERT_FATAL)?;
        ssl.set_private_key(&cert.key).map_err(|_| SniError::ALERT_FATAL)?;
        for extra in &cert.chain {
            ssl.add_chain_cert(extra.clone()).map_err(|_| SniError::ALERT_FATAL)?;
        }
        Ok(())
    });
    b.set_alpn_select_callback(|_, offered| openssl::ssl::select_next_proto(b"\x08http/1.1", offered).ok_or(AlpnError::NOACK));
    Ok(Arc::new(b.build()))
}

pub struct DynamicCerts {
    pub plan: Arc<ArcSwap<Plan>>,
}

#[async_trait]
impl TlsAccept for DynamicCerts {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let sni = ssl.servername(NameType::HOST_NAME).unwrap_or("");
        let plan = self.plan.load();
        let Some(cert) = plan.cert_for(sni) else {
            return;
        };
        if ext::ssl_use_certificate(ssl, &cert.leaf).is_err() {
            return;
        }
        if ext::ssl_use_private_key(ssl, &cert.key).is_err() {
            return;
        }
        for extra in &cert.chain {
            let _ = ext::ssl_add_chain_cert(ssl, extra);
        }
    }
}
