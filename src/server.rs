use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{info, warn};

use crate::config::Config;
use crate::metrics::{log_shutdown_summary, Metrics};
use crate::socks5::handshake::handle_client;

/// Async accept loop: one Tokio task per client, capped by a semaphore.
pub struct Server {
    listener: TcpListener,
    config: Arc<Config>,
    semaphore: Arc<Semaphore>,
    metrics: Arc<Metrics>,
}

impl Server {
    pub fn new(listener: TcpListener, config: Config, metrics: Arc<Metrics>) -> Self {
        let max = config.max_connections;
        Self {
            listener,
            config: Arc::new(config),
            semaphore: Arc::new(Semaphore::new(max)),
            metrics,
        }
    }

    pub async fn run(
        &self,
        mut shutdown: tokio::sync::broadcast::Receiver<()>,
    ) -> std::io::Result<()> {
        info!(
            listen = %format!("{}:{}", self.config.listen_ip, self.config.port),
            max_connections = self.config.max_connections,
            "shkar5ki started"
        );

        loop {
            // select! makes shutdown responsive even while blocked in accept().
            tokio::select! {
                _ = shutdown.recv() => {
                    info!("shutdown signal received, stopping accept loop");
                    break;
                }
                accept = self.listener.accept() => {
                    match accept {
                        Ok((stream, peer)) => {
                            // try_acquire (non-blocking): reject at capacity instead of queuing
                            // unbounded tasks, which would OOM under load.
                            let permit = match self.semaphore.clone().try_acquire_owned() {
                                Ok(p) => p,
                                Err(_) => {
                                    warn!(client = %peer, "rejecting connection: at capacity");
                                    drop(stream);
                                    continue;
                                }
                            };
                            let config = Arc::clone(&self.config);
                            let metrics = Arc::clone(&self.metrics);
                            // Owned permit is moved into the task; dropped when client finishes,
                            // releasing the semaphore slot.
                            tokio::spawn(async move {
                                handle_client(stream, peer, config, metrics, permit).await;
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "accept failed");
                        }
                    }
                }
            }
        }

        log_shutdown_summary(&self.metrics);
        Ok(())
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }
}

/// Run server for tests with injected config and listener.
pub async fn run_with_listener(
    listener: TcpListener,
    config: Config,
    shutdown: tokio::sync::broadcast::Receiver<()>,
) -> std::io::Result<()> {
    let server = Server::new(listener, config, Metrics::new());
    server.run(shutdown).await
}
