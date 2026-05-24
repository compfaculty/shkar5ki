use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use crate::config::Credentials;
use crate::socks5::protocol::AuthMethod;

/// Shared auth state: credential requirement, IP whitelist, auth-once mode.
///
/// The whitelist is behind `Arc<RwLock<>>` so `-1` can mutate it from concurrent client tasks.
#[derive(Debug)]
pub struct AuthPolicy {
    require_credentials: bool,
    auth_once: bool,
    /// True when -1 or -w enabled (IPs may be added after successful auth).
    whitelist_mode: bool,
    whitelist: Arc<RwLock<HashSet<IpAddr>>>,
}

impl AuthPolicy {
    pub fn new(require_credentials: bool, auth_once: bool, whitelist_mode: bool) -> Self {
        Self {
            require_credentials,
            auth_once,
            whitelist_mode,
            whitelist: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    pub fn add_whitelisted(&self, ip: IpAddr) {
        if let Ok(mut guard) = self.whitelist.write() {
            guard.insert(ip);
        }
    }

    pub fn whitelist_handle(&self) -> Arc<RwLock<HashSet<IpAddr>>> {
        Arc::clone(&self.whitelist)
    }

    pub fn is_whitelisted(&self, client_ip: IpAddr) -> bool {
        self.whitelist
            .read()
            .map(|g| g.contains(&client_ip))
            .unwrap_or(false)
    }

    pub fn add_client_ip(&self, client_ip: IpAddr) {
        if self.whitelist_mode {
            if let Ok(mut guard) = self.whitelist.write() {
                guard.insert(client_ip);
            }
        }
    }

    pub fn auth_once_enabled(&self) -> bool {
        self.auth_once
    }

    /// Intersect client-offered methods with server policy (RFC 1928 §3).
    ///
    /// Whitelisted IPs may use NoAuth even when credentials are configured (`-w` / `-1`).
    pub fn select_method(&self, methods: &[u8], client_ip: IpAddr) -> AuthMethod {
        let whitelisted = self.require_credentials && self.is_whitelisted(client_ip);

        for &m in methods {
            match m {
                0 if !self.require_credentials || whitelisted => return AuthMethod::NoAuth,
                2 if self.require_credentials => return AuthMethod::UsernamePassword,
                _ => {}
            }
        }
        AuthMethod::Invalid
    }

    pub fn check_credentials(&self, creds: &Credentials, user: &str, pass: &str) -> bool {
        creds.user == user && creds.pass == pass
    }
}

impl Clone for AuthPolicy {
    fn clone(&self) -> Self {
        Self {
            require_credentials: self.require_credentials,
            auth_once: self.auth_once,
            whitelist_mode: self.whitelist_mode,
            whitelist: Arc::clone(&self.whitelist),
        }
    }
}
