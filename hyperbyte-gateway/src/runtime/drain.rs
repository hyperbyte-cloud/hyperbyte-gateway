//! Stopping without cutting anyone off.
//!
//! On SIGTERM the process keeps serving. Clients are told to connect elsewhere: HTTP/1
//! responses carry `Connection: close` and HTTP/2 connections get GOAWAY. New connections
//! are still accepted, because Kubernetes keeps sending them until the endpoint's removal
//! has spread. After that, idle connections are closed, and the process exits once every
//! request has finished or [`DrainSignal::limit`] has passed.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::server::{ShutdownSignal, ShutdownSignalWatch, ShutdownWatch, UnixShutdownSignalWatch};
use tokio::sync::watch;

const SERVING: u8 = 0;
const STARTED: u8 = 1;
const CLOSING_IDLE: u8 = 2;

/// How long the removal of the endpoint takes to reach every node.
const PROPAGATION: Duration = Duration::from_secs(3);

/// How far the process is with stopping.
#[derive(Debug)]
pub struct Drain {
    phase: AtomicU8,
    signal: watch::Sender<bool>,
}

impl Default for Drain {
    fn default() -> Self {
        Self { phase: AtomicU8::new(SERVING), signal: watch::channel(false).0 }
    }
}

impl Drain {
    /// Responses should end their connection.
    pub fn started(&self) -> bool {
        self.phase.load(Ordering::Relaxed) >= STARTED
    }

    /// Connections between requests should be closed.
    pub fn closing_idle(&self) -> bool {
        self.phase.load(Ordering::Relaxed) >= CLOSING_IDLE
    }

    /// Changes at each step; HTTP/2 connections send GOAWAY when it does.
    pub fn watch(&self) -> ShutdownWatch {
        self.signal.subscribe()
    }

    fn enter(&self, phase: u8) {
        self.phase.store(phase, Ordering::Relaxed);
        self.signal.send_replace(true);
    }
}

/// Pingora's shutdown signal, held back until the connections are drained.
pub struct DrainSignal {
    pub drain: Arc<Drain>,
    /// Longest wait for requests in progress.
    pub limit: Duration,
}

#[async_trait]
impl ShutdownSignalWatch for DrainSignal {
    async fn recv(&self) -> ShutdownSignal {
        let signal = UnixShutdownSignalWatch.recv().await;
        if !matches!(signal, ShutdownSignal::GracefulTerminate) {
            return signal;
        }
        log::info!("stopping: {} client connections to finish", crate::metrics::open_clients());
        self.drain.enter(STARTED);
        tokio::time::sleep(PROPAGATION).await;
        self.drain.enter(CLOSING_IDLE);
        let finished = async {
            while crate::metrics::open_clients() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        if tokio::time::timeout(self.limit, finished).await.is_err() {
            log::warn!("stopping with {} client connections still open", crate::metrics::open_clients());
        }
        signal
    }
}
