use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Default)]
pub struct Metrics {
    active: AtomicU64,
    total_connections: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    auth_failures: AtomicU64,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn connection_opened(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn connection_closed(&self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn bytes_relayed(&self, up: u64, down: u64) {
        self.bytes_up.fetch_add(up, Ordering::Relaxed);
        self.bytes_down.fetch_add(down, Ordering::Relaxed);
    }

    pub fn auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            active: self.active.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MetricsSnapshot {
    pub active: u64,
    pub total_connections: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub auth_failures: u64,
}

#[cfg(feature = "metrics")]
pub fn log_shutdown_summary(m: &Metrics) {
    let s = m.snapshot();
    tracing::info!(
        active = s.active,
        total = s.total_connections,
        bytes_up = s.bytes_up,
        bytes_down = s.bytes_down,
        auth_failures = s.auth_failures,
        "metrics summary"
    );
}

#[cfg(not(feature = "metrics"))]
pub fn log_shutdown_summary(_m: &Metrics) {}
