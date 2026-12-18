//! Wake reconciliation when watched objects change, instead of waiting for the next poll.
//!
//! Only metadata is watched; reconcile still lists the full objects. The poll in the
//! controller loop stays as a fallback.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use k8s_openapi::api::core::v1::{Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::{Api, ListParams, WatchEvent, WatchParams};
use kube::{Client, Resource};
use serde::de::DeserializeOwned;
use tokio::sync::Notify;

use crate::controller::gateway::{Gateway, GatewayClass, HTTPRoute, ReferenceGrant};

/// Watch `api`'s kind forever; every add, modify or delete wakes `notify`.
async fn watch_kind<K>(api: Api<K>, notify: Arc<Notify>)
where
    K: Resource + Clone + DeserializeOwned + std::fmt::Debug + Send + 'static,
    K::DynamicType: Default,
{
    loop {
        let version = match api.list_metadata(&ListParams::default().limit(1)).await {
            Ok(list) => list.metadata.resource_version.unwrap_or_default(),
            Err(err) => {
                log::debug!("watch list: {err}");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        match api.watch_metadata(&WatchParams::default().timeout(290), &version).await {
            Ok(stream) => {
                let mut stream = stream.boxed();
                while let Some(event) = stream.next().await {
                    match event {
                        Ok(WatchEvent::Added(_)) | Ok(WatchEvent::Modified(_)) | Ok(WatchEvent::Deleted(_)) => notify.notify_one(),
                        Ok(WatchEvent::Bookmark(_)) => {}
                        Ok(WatchEvent::Error(_)) | Err(_) => break,
                    }
                }
            }
            Err(err) => {
                log::debug!("watch: {err}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

/// Start the watches a process needs. A data plane does not watch Ingresses.
pub fn spawn(client: &Client, data_plane: bool) -> Arc<Notify> {
    let notify = Arc::new(Notify::new());
    macro_rules! watch {
        ($kind:ty) => {
            tokio::spawn(watch_kind(Api::<$kind>::all(client.clone()), Arc::clone(&notify)));
        };
    }
    watch!(Gateway);
    watch!(HTTPRoute);
    watch!(GatewayClass);
    watch!(ReferenceGrant);
    watch!(Service);
    watch!(EndpointSlice);
    watch!(Secret);
    if !data_plane {
        watch!(Ingress);
    }
    notify
}
