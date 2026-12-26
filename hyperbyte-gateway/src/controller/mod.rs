pub(crate) mod access;
pub mod annotations;
pub mod ca;
mod changes;
mod compile;
pub(crate) mod events;
pub mod gateway;
pub mod provision;
pub mod push;
pub mod snapshot;
mod status;
mod watch;

pub use compile::{apply_basic_auth, backend_policy, compile, ClusterView, CompileOutput, WatchConfig};
pub use status::{publish_addresses, status_changed};

/// Whether the controller configured by `cfg` serves this Ingress.
pub fn compile_selects(ing: &k8s_openapi::api::networking::v1::Ingress, cfg: &WatchConfig) -> bool {
    compile::ingress_selected(ing, cfg)
}
pub use watch::{Controller, Flags, GatewayMode};
