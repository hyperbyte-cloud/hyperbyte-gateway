pub mod annotations;
mod changes;
pub(crate) mod events;
pub mod provision;
pub mod ca;
mod compile;
pub mod push;
pub mod snapshot;
pub mod gateway;
mod status;
mod watch;

pub use compile::{
    apply_basic_auth, backend_policy, compile, ClusterView, CompileOutput, WatchConfig,
};
pub use status::{publish_addresses, status_changed};

/// Whether the controller configured by `cfg` serves this Ingress.
pub fn compile_selects(ing: &k8s_openapi::api::networking::v1::Ingress, cfg: &WatchConfig) -> bool {
    compile::ingress_selected(ing, cfg)
}
pub use watch::{Controller, Flags, GatewayMode};
