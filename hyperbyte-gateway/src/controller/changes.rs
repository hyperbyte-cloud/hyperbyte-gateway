//! What changed in the cluster, so reconciliation re-reads only that.
//!
//! Each kind is watched for metadata only. An event marks its kind stale and wakes the
//! controller, which lists the stale kinds and keeps the rest. A watch that starts, or
//! starts again, marks its kind too, so nothing that happened between two watches is missed.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use k8s_openapi::api::core::v1::{Namespace, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::{Api, ListParams, WatchEvent, WatchParams};
use kube::{Client, Resource};
use serde::de::DeserializeOwned;
use tokio::sync::Notify;

use crate::controller::gateway::{Gateway, GatewayClass, HTTPRoute, ReferenceGrant};

/// How long a kind whose watch fails waits before the next try (and re-list).
const WATCH_RETRY: Duration = Duration::from_secs(5);

/// A watched kind; the value is its bit in [`Changes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ingress = 1 << 0,
    Service = 1 << 1,
    EndpointSlice = 1 << 2,
    Secret = 1 << 3,
    GatewayClass = 1 << 4,
    Gateway = 1 << 5,
    HttpRoute = 1 << 6,
    ReferenceGrant = 1 << 7,
    Namespace = 1 << 8,
}

/// Every kind's bit.
pub const ALL_KINDS: u32 = (1 << 9) - 1;

#[derive(Default)]
pub struct Changes {
    stale: AtomicU32,
    notify: Notify,
}

impl Changes {
    pub fn mark(&self, kind: Kind) {
        self.stale.fetch_or(kind as u32, Ordering::AcqRel);
        self.notify.notify_one();
    }

    pub fn any(&self) -> bool {
        self.stale.load(Ordering::Acquire) != 0
    }

    /// Whether `kind` is stale, clearing it. Call before listing: a change during the list
    /// marks the kind again.
    pub fn take(&self, kind: Kind) -> bool {
        self.stale.fetch_and(!(kind as u32), Ordering::AcqRel) & kind as u32 != 0
    }

    /// Mark without waking, for a list that failed: the controller's own tick retries it.
    pub fn put_back(&self, kind: Kind) {
        self.stale.fetch_or(kind as u32, Ordering::AcqRel);
    }

    pub async fn notified(&self) {
        self.notify.notified().await;
    }
}

/// Watch `api`'s kind forever.
async fn watch_kind<K>(api: Api<K>, kind: Kind, changes: Arc<Changes>)
where
    K: Resource + Clone + DeserializeOwned + std::fmt::Debug + Send + 'static,
    K::DynamicType: Default,
{
    let mut absent = false;
    loop {
        let version = match api.list_metadata(&ListParams::default().limit(1)).await {
            Ok(list) => list.metadata.resource_version.unwrap_or_default(),
            Err(err) => {
                log::debug!("watch list {kind:?}: {err}");
                // An uninstalled CRD stays absent; one mark is enough to notice it went.
                let missing = matches!(&err, kube::Error::Api(status) if status.code == 404);
                if !(missing && absent) {
                    changes.mark(kind);
                }
                absent = missing;
                tokio::time::sleep(WATCH_RETRY).await;
                continue;
            }
        };
        absent = false;
        changes.mark(kind);
        let failed = match api.watch_metadata(&WatchParams::default().timeout(290), &version).await {
            Ok(stream) => {
                let mut stream = stream.boxed();
                loop {
                    match stream.next().await {
                        Some(Ok(WatchEvent::Added(_) | WatchEvent::Modified(_) | WatchEvent::Deleted(_))) => changes.mark(kind),
                        Some(Ok(WatchEvent::Bookmark(_))) => {}
                        Some(Ok(WatchEvent::Error(_)) | Err(_)) => break true,
                        None => break false,
                    }
                }
            }
            Err(err) => {
                log::debug!("watch {kind:?}: {err}");
                true
            }
        };
        if failed {
            tokio::time::sleep(WATCH_RETRY).await;
        }
    }
}

/// Start the controller's watches. Every kind is marked within moments of starting.
pub fn spawn(client: &Client) -> Arc<Changes> {
    let changes = Arc::new(Changes::default());
    macro_rules! watch {
        ($($kind:ty => $bit:ident),* $(,)?) => {
            $(tokio::spawn(watch_kind(Api::<$kind>::all(client.clone()), Kind::$bit, Arc::clone(&changes)));)*
        };
    }
    watch!(
        Ingress => Ingress,
        Service => Service,
        EndpointSlice => EndpointSlice,
        Secret => Secret,
        GatewayClass => GatewayClass,
        Gateway => Gateway,
        HTTPRoute => HttpRoute,
        ReferenceGrant => ReferenceGrant,
        Namespace => Namespace,
    );
    changes
}
