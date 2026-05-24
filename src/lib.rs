//! shkar5ki — async SOCKS5 TCP proxy (MicroSocks-compatible CLI).
//!
//! Request path: `Server` accepts clients → `handle_client` runs SOCKS5 handshake →
//! `connect_target` dials the destination → `relay_bidirectional` copies bytes until
//! idle timeout or EOF.

pub mod auth;
pub mod config;
pub mod listener;
pub mod logging;
pub mod metrics;
pub mod net;
pub mod relay;
pub mod server;
pub mod socks5;

pub use config::Config;
