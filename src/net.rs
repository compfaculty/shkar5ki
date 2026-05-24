use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::net::{TcpSocket, TcpStream};
use tracing::debug;

use crate::socks5::protocol::{ConnectRequest, ReplyCode, SocksError};

/// Map OS connect errors to SOCKS5 reply codes (RFC 1928 §6).
pub fn map_io_error(err: io::Error) -> SocksError {
    match err.kind() {
        io::ErrorKind::TimedOut => SocksError::TtlExpired,
        io::ErrorKind::ConnectionRefused => SocksError::ConnectionRefused,
        io::ErrorKind::NetworkUnreachable => SocksError::NetworkUnreachable,
        io::ErrorKind::HostUnreachable => SocksError::HostUnreachable,
        _ => SocksError::GeneralFailure,
    }
}

/// Dial the CONNECT target. Domain requests trigger async DNS; literal IPs skip lookup.
///
/// When `-b` is set, outbound sockets bind to that IP and address family order prefers
/// matching v4/v6 first (important on dual-stack hosts).
pub async fn connect_target(
    req: &ConnectRequest,
    outbound_bind: Option<IpAddr>,
    client_label: &str,
) -> Result<TcpStream, SocksError> {
    let host = &req.host_label;
    let port = req.target.port();

    // Domain ATYPE stores 0.0.0.0 placeholder; unspecified IP means "resolve host_label".
    let addrs: Vec<SocketAddr> = if req.target.ip().is_unspecified() {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|_| SocksError::GeneralFailure)?
            .collect()
    } else {
        vec![req.target]
    };

    if addrs.is_empty() {
        return Err(SocksError::GeneralFailure);
    }

    // Prefer same address family as bind IP so connect() doesn't fail on wrong socket type.
    let ordered: Vec<SocketAddr> = match outbound_bind {
        Some(IpAddr::V4(_)) => addrs
            .iter()
            .filter(|a| a.is_ipv4())
            .chain(addrs.iter().filter(|a| a.is_ipv6()))
            .copied()
            .collect(),
        Some(IpAddr::V6(_)) => addrs
            .iter()
            .filter(|a| a.is_ipv6())
            .chain(addrs.iter().filter(|a| a.is_ipv4()))
            .copied()
            .collect(),
        None => addrs,
    };

    // Try each resolved address until one succeeds (happy eyeballs-lite).
    let mut last_err = SocksError::GeneralFailure;
    for target in ordered {
        debug!(client = client_label, %host, port, %target, "connecting outbound");
        let result = if let Some(bind_ip) = outbound_bind {
            connect_bound(bind_ip, target).await
        } else {
            TcpStream::connect(target).await.map_err(map_io_error)
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Create a family-matched socket, bind to `bind_ip:0`, then connect to `target`.
async fn connect_bound(bind_ip: IpAddr, target: SocketAddr) -> Result<TcpStream, SocksError> {
    let bind_addr = SocketAddr::new(bind_ip, 0);
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|_| SocksError::GeneralFailure)?;

    socket.bind(bind_addr).map_err(map_io_error)?;
    socket.connect(target).await.map_err(map_io_error)
}

/// Convenience wrapper used by callers that only need the wire reply byte.
pub fn reply_from_error(err: SocksError) -> ReplyCode {
    err.reply_code()
}
