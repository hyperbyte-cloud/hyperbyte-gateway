use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::metrics;

pub struct Health {
    pub port: u16,
    /// `/readyz` answers 200 once set. A data plane sets it when its first config arrives.
    pub ready: Arc<std::sync::atomic::AtomicBool>,
    /// What is being served, for the metrics about backends and certificates.
    pub plan: Arc<arc_swap::ArcSwap<crate::plan::Plan>>,
}

#[async_trait]
impl BackgroundService for Health {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let listener = match crate::listen_everywhere(self.port).await {
            Ok(listener) => listener,
            Err(err) => {
                log::error!("healthz bind {}: {err}", self.port);
                return;
            }
        };
        log::info!("healthz listening on :{}", self.port);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else {
                        // Out of file descriptors, most likely: do not spin.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let ready = self.ready.load(std::sync::atomic::Ordering::Relaxed);
                    let plan = Arc::clone(&self.plan);
                    tokio::spawn(async move {
                        let mut buf = BytesMut::with_capacity(1024);
                        let _ = tokio::time::timeout(Duration::from_secs(2), async {
                            let mut tmp = [0u8; 512];
                            loop {
                                let n = sock.read(&mut tmp).await?;
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                                if buf.len() > 8192 {
                                    break;
                                }
                            }
                            Ok::<(), std::io::Error>(())
                        }).await;
                        let path = request_path(&buf);
                        let (status, content_type, body) = match path {
                            "/healthz" | "/healthz/" => (200, "text/plain", "ok\n".to_string()),
                            "/readyz" | "/readyz/" if ready => (200, "text/plain", "ok\n".to_string()),
                            "/readyz" | "/readyz/" => (503, "text/plain", "waiting for config\n".to_string()),
                            "/metrics" => (200, "text/plain; version=0.0.4", metrics::encode(&plan.load_full())),
                            _ => (404, "text/plain", "not found\n".to_string()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} {}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            match status {
                                200 => "OK",
                                503 => "Service Unavailable",
                                _ => "Not Found",
                            },
                            body.len(),
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    }
}

fn request_path(buf: &[u8]) -> &str {
    let text = std::str::from_utf8(buf).unwrap_or("");
    let mut parts = text.split_whitespace();
    let _method = parts.next();
    parts.next().unwrap_or("/").split('?').next().unwrap_or("/")
}

/// Holds the port so callers can name the service without starting it.
pub fn health_port(service: &Arc<Health>) -> u16 {
    service.port
}
