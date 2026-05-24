use clap::Parser;
use std::net::IpAddr;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::auth::AuthPolicy;

/// Default max concurrent clients (backpressure when exhausted).
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;

/// Idle relay timeout (15 minutes), matching original microsocks.
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 900;

#[derive(Parser, Debug)]
#[command(
    name = "shkar5ki",
    about = "Lightweight SOCKS5 proxy server",
    disable_help_flag = true,
    disable_version_flag = true
)]
pub struct Cli {
    /// Auth-once: successful user/pass adds client IP to whitelist.
    #[arg(short = '1')]
    pub auth_once: bool,

    /// Disable logging.
    #[arg(short = 'q')]
    pub quiet: bool,

    /// Outbound bind address for proxied connections.
    #[arg(short = 'b')]
    pub bind_addr: Option<String>,

    /// Listen address (default 0.0.0.0).
    #[arg(short = 'i', default_value = "0.0.0.0")]
    pub listen_ip: String,

    /// SOCKS password (requires -u).
    #[arg(short = 'P')]
    pub password: Option<String>,

    /// Listen port (default 1080).
    #[arg(short = 'p', default_value_t = 1080)]
    pub port: u16,

    /// SOCKS username (requires -P).
    #[arg(short = 'u')]
    pub user: Option<String>,

    /// Comma-separated IP whitelist (no-auth for listed IPs; requires user/pass).
    #[arg(short = 'w')]
    pub whitelist: Option<String>,
}

#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
}

#[derive(Debug)]
pub struct Config {
    pub listen_ip: String,
    pub port: u16,
    pub quiet: bool,
    pub credentials: Option<Credentials>,
    pub auth: AuthPolicy,
    pub outbound_bind: Option<IpAddr>,
    pub max_connections: usize,
    pub idle_timeout_secs: u64,
}

impl Config {
    pub fn from_cli(cli: Cli) -> Result<Self, String> {
        let has_user = cli.user.is_some();
        let has_pass = cli.password.is_some();
        if has_user != has_pass {
            return Err("user and pass must be used together".into());
        }

        let whitelist_mode = cli.auth_once || cli.whitelist.is_some();
        if whitelist_mode && !has_pass {
            return Err("-1/-w options must be used together with user/pass".into());
        }

        let credentials = match (cli.user, cli.password) {
            (Some(user), Some(pass)) => Some(Credentials { user, pass }),
            _ => None,
        };

        let auth = AuthPolicy::new(credentials.is_some(), cli.auth_once, whitelist_mode);

        if let Some(ref wl) = cli.whitelist {
            for entry in wl.split(',') {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                let ip: IpAddr = entry
                    .parse()
                    .map_err(|_| format!("error: failed to resolve {entry}"))?;
                auth.add_whitelisted(ip);
            }
        }

        let outbound_bind = match cli.bind_addr {
            Some(ref s) => {
                let ip: IpAddr = s
                    .parse()
                    .map_err(|_| format!("error: invalid bind address {s}"))?;
                Some(ip)
            }
            None => None,
        };

        let max_connections = std::env::var("SHKAR5KI_MAX_CONN")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_MAX_CONNECTIONS);

        Ok(Config {
            listen_ip: cli.listen_ip,
            port: cli.port,
            quiet: cli.quiet,
            credentials,
            auth,
            outbound_bind,
            max_connections,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
        })
    }

    /// Build config for integration tests with overrides.
    pub fn for_test(
        port: u16,
        credentials: Option<(String, String)>,
        whitelist: Vec<IpAddr>,
        auth_once: bool,
        idle_timeout_secs: u64,
    ) -> Self {
        let creds = credentials.map(|(user, pass)| Credentials { user, pass });
        let require_auth = creds.is_some();
        let auth = AuthPolicy::new(require_auth, auth_once, auth_once || !whitelist.is_empty());
        for ip in whitelist {
            auth.add_whitelisted(ip);
        }
        Config {
            listen_ip: "127.0.0.1".into(),
            port,
            quiet: true,
            credentials: creds,
            auth,
            outbound_bind: None,
            max_connections: 64,
            idle_timeout_secs,
        }
    }
}

pub fn print_usage() {
    eprintln!(
        "shkar5ki SOCKS5 Server\n\
         ----------------------\n\
         usage: shkar5ki -1 -q -i listenip -p port -u user -P pass -b bindaddr -w ips\n\
         all arguments are optional.\n\
         by default listenip is 0.0.0.0 and port 1080.\n\n\
         option -q disables logging.\n\
         option -b specifies which ip outgoing connections are bound to\n\
         option -w allows a comma-separated whitelist of ip addresses\n\
          that may use the proxy without user/pass authentication.\n\
         option -1 activates auth_once mode: after successful user/pass,\n\
          the client IP is whitelisted for no-auth.\n\
         Send SIGINT/SIGTERM for graceful shutdown.\n"
    );
}
