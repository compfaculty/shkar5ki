use std::io;
use std::net::{SocketAddr, ToSocketAddrs};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tracing::debug;

/// Bind TCP listener with SO_REUSEADDR (+ SO_REUSEPORT on Unix) for quick restarts.
pub async fn bind_listener(listen_ip: &str, port: u16) -> io::Result<TcpListener> {
    let addr_str = format!("{listen_ip}:{port}");
    let mut last_err = None;

    for addr in addr_str.to_socket_addrs()? {
        match try_bind(addr) {
            Ok(listener) => {
                debug!(%addr, "listening");
                return Ok(listener);
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("could not bind to {addr_str}"),
        )
    }))
}

fn try_bind(addr: SocketAddr) -> io::Result<TcpListener> {
    // socket2 for reuse flags, then hand off to Tokio via nonblocking + from_std.
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    socket.set_reuse_port(true).ok();
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}
