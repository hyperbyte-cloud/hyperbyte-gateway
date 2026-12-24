mod drain;
mod external_auth;
#[doc(hidden)]
pub mod h1;
pub mod h2_handoff;
pub(crate) mod log;
pub(crate) mod proxy;
pub(crate) mod tls;
pub(crate) mod upstream;

pub use drain::{Drain, DrainSignal};
pub use h1::serve as serve_http;
pub use h1::{serve_with as serve_http_with, ServeOptions};
pub use log::AccessLog;
pub use proxy::IngressProxy;
pub use tls::{tls_acceptor, Acceptors, DynamicCerts};
pub use upstream::build_peer;
