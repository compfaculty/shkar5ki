use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::auth::AuthPolicy;
use crate::config::{Config, Credentials};
use crate::metrics::Metrics;
use crate::net::connect_target;
use crate::relay::relay_bidirectional;
use crate::socks5::protocol::{
    encode_auth_response, encode_connect_reply, encode_method_response, parse_auth_request,
    parse_connect_request, parse_method_request, AuthMethod, ReplyCode, SocksError,
};

/// SOCKS5 handshake state machine (RFC 1928 + RFC 1929 username/password).
#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakeState {
    MethodSelect,
    NeedAuth,
    Authed,
}

/// Run method negotiation → optional auth → CONNECT, returning the dialed remote stream.
///
/// All protocol frames are read into a reusable 1 KiB buffer; each state consumes one frame.
pub async fn run_handshake(
    stream: &mut TcpStream,
    client_ip: IpAddr,
    auth: &AuthPolicy,
    credentials: Option<&Credentials>,
    outbound_bind: Option<IpAddr>,
    client_label: &str,
) -> Result<TcpStream, SocksError> {
    let mut state = HandshakeState::MethodSelect;
    let mut buf = vec![0u8; 1024];

    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|_| SocksError::GeneralFailure)?;
        if n == 0 {
            return Err(SocksError::GeneralFailure);
        }
        let frame = &buf[..n];

        match state {
            HandshakeState::MethodSelect => {
                // Client sends VER | NMETHODS | METHODS[]; we pick one and reply VER | METHOD.
                let methods = parse_method_request(frame)?;
                let method = auth.select_method(&methods, client_ip);
                stream
                    .write_all(&encode_method_response(method))
                    .await
                    .map_err(|_| SocksError::GeneralFailure)?;

                if method == AuthMethod::Invalid {
                    return Err(SocksError::NotAllowed);
                }
                if method == AuthMethod::NoAuth {
                    state = HandshakeState::Authed;
                } else {
                    state = HandshakeState::NeedAuth;
                }
            }
            HandshakeState::NeedAuth => {
                // RFC 1929 sub-negotiation: VER | ULEN | USER | PLEN | PASS.
                let creds = credentials.ok_or(SocksError::NotAllowed)?;
                let (user, pass) = parse_auth_request(frame)?;
                let ok = auth.check_credentials(creds, &user, &pass);
                let status = if ok {
                    ReplyCode::Success
                } else {
                    ReplyCode::NotAllowed
                };
                stream
                    .write_all(&encode_auth_response(status))
                    .await
                    .map_err(|_| SocksError::GeneralFailure)?;

                if !ok {
                    return Err(SocksError::NotAllowed);
                }

                // Auth-once (-1): remember this IP so future connects skip user/pass.
                if !auth.is_whitelisted(client_ip) {
                    auth.add_client_ip(client_ip);
                }
                state = HandshakeState::Authed;
            }
            HandshakeState::Authed => {
                // CONNECT request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT.
                let req = parse_connect_request(frame)?;
                match connect_target(&req, outbound_bind, client_label).await {
                    Ok(remote) => {
                        stream
                            .write_all(&encode_connect_reply(ReplyCode::Success))
                            .await
                            .map_err(|_| SocksError::GeneralFailure)?;
                        info!(
                            client = client_label,
                            target = %req.host_label,
                            port = req.target.port(),
                            "connected"
                        );
                        return Ok(remote);
                    }
                    Err(e) => {
                        // Best-effort error reply before closing; client may already be gone.
                        let code = e.reply_code();
                        stream.write_all(&encode_connect_reply(code)).await.ok();
                        return Err(e);
                    }
                }
            }
        }
    }
}

/// Per-client task: handshake, then relay until idle/EOF. `_permit` holds a semaphore slot.
pub async fn handle_client(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    config: Arc<Config>,
    metrics: Arc<Metrics>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let client_ip = peer.ip();
    let client_label = peer.to_string();
    metrics.connection_opened();

    let remote = match run_handshake(
        &mut stream,
        client_ip,
        &config.auth,
        config.credentials.as_ref(),
        config.outbound_bind,
        &client_label,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            debug!(client = %client_label, error = %e, "handshake failed");
            metrics.auth_failure();
            metrics.connection_closed();
            return;
        }
    };

    let idle = Duration::from_secs(config.idle_timeout_secs);
    match relay_bidirectional(stream, remote, idle).await {
        Ok((up, down)) => {
            metrics.bytes_relayed(up, down);
        }
        Err(e) => {
            warn!(client = %client_label, error = %e, "relay error");
        }
    }

    metrics.connection_closed();
}
