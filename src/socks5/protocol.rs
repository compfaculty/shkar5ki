use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;

// --- RFC 1928 / RFC 1929 constants and wire types ---

pub const SOCKS5_VERSION: u8 = 5;
pub const AUTH_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    NoAuth = 0,
    GssApi = 1,
    UsernamePassword = 2,
    Invalid = 0xFF,
}

impl From<AuthMethod> for u8 {
    fn from(value: AuthMethod) -> Self {
        value as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyCode {
    Success = 0,
    GeneralFailure = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    TtlExpired = 6,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

impl ReplyCode {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksCommand {
    Connect = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressType {
    Ipv4 = 1,
    Domain = 3,
    Ipv6 = 4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    pub command: SocksCommand,
    pub target: SocketAddr,
    pub host_label: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SocksError {
    #[error("general failure")]
    GeneralFailure,
    #[error("not allowed")]
    NotAllowed,
    #[error("network unreachable")]
    NetworkUnreachable,
    #[error("host unreachable")]
    HostUnreachable,
    #[error("connection refused")]
    ConnectionRefused,
    #[error("ttl expired")]
    TtlExpired,
    #[error("command not supported")]
    CommandNotSupported,
    #[error("address type not supported")]
    AddressTypeNotSupported,
    #[error("invalid frame")]
    InvalidFrame,
}

impl SocksError {
    pub fn reply_code(&self) -> ReplyCode {
        match self {
            Self::GeneralFailure => ReplyCode::GeneralFailure,
            Self::NotAllowed => ReplyCode::NotAllowed,
            Self::NetworkUnreachable => ReplyCode::NetworkUnreachable,
            Self::HostUnreachable => ReplyCode::HostUnreachable,
            Self::ConnectionRefused => ReplyCode::ConnectionRefused,
            Self::TtlExpired => ReplyCode::TtlExpired,
            Self::CommandNotSupported => ReplyCode::CommandNotSupported,
            Self::AddressTypeNotSupported => ReplyCode::AddressTypeNotSupported,
            Self::InvalidFrame => ReplyCode::GeneralFailure,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksVersion {
    V5 = 5,
}

pub fn parse_method_request(buf: &[u8]) -> Result<Vec<u8>, SocksError> {
    // [VER=5][NMETHODS][METHODS...]
    if buf.len() < 2 || buf[0] != SOCKS5_VERSION {
        return Err(SocksError::InvalidFrame);
    }
    let nmethods = buf[1] as usize;
    if buf.len() < 2 + nmethods {
        return Err(SocksError::InvalidFrame);
    }
    Ok(buf[2..2 + nmethods].to_vec())
}

pub fn encode_method_response(method: AuthMethod) -> [u8; 2] {
    [SOCKS5_VERSION, method as u8]
}

pub fn parse_auth_request(buf: &[u8]) -> Result<(String, String), SocksError> {
    // RFC 1929: [VER=1][ULEN][USER...][PLEN][PASS...]
    if buf.len() < 5 || buf[0] != AUTH_VERSION {
        return Err(SocksError::InvalidFrame);
    }
    let ulen = buf[1] as usize;
    if buf.len() < 2 + ulen + 1 {
        return Err(SocksError::InvalidFrame);
    }
    let plen = buf[2 + ulen] as usize;
    if buf.len() < 2 + ulen + 1 + plen {
        return Err(SocksError::InvalidFrame);
    }
    let user = String::from_utf8_lossy(&buf[2..2 + ulen]).into_owned();
    let pass = String::from_utf8_lossy(&buf[2 + ulen + 1..2 + ulen + 1 + plen]).into_owned();
    Ok((user, pass))
}

pub fn encode_auth_response(status: ReplyCode) -> [u8; 2] {
    [AUTH_VERSION, status.as_u8()]
}

pub fn parse_connect_request(buf: &[u8]) -> Result<ConnectRequest, SocksError> {
    // [VER][CMD=CONNECT][RSV=0][ATYP][DST.ADDR][DST.PORT]
    if buf.len() < 5 || buf[0] != SOCKS5_VERSION {
        return Err(SocksError::InvalidFrame);
    }
    if buf[1] != SocksCommand::Connect as u8 {
        return Err(SocksError::CommandNotSupported);
    }
    if buf[2] != 0 {
        return Err(SocksError::InvalidFrame);
    }

    let (host_label, ip) = match buf[3] {
        1 => {
            if buf.len() < 10 {
                return Err(SocksError::InvalidFrame);
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            (ip.to_string(), IpAddr::V4(ip))
        }
        3 => {
            let len = buf[4] as usize;
            if buf.len() < 5 + len + 2 {
                return Err(SocksError::InvalidFrame);
            }
            let domain = String::from_utf8_lossy(&buf[5..5 + len]).into_owned();
            // DNS deferred to connect_target(); placeholder IP marks "needs lookup".
            (domain.clone(), IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        }
        4 => {
            if buf.len() < 22 {
                return Err(SocksError::InvalidFrame);
            }
            let octets: [u8; 16] = buf[4..20].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            (ip.to_string(), IpAddr::V6(ip))
        }
        _ => return Err(SocksError::AddressTypeNotSupported),
    };

    let port_offset = match buf[3] {
        1 => 8,
        3 => 5 + buf[4] as usize,
        4 => 20,
        _ => unreachable!(),
    };
    let port = u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]);
    let target = SocketAddr::new(ip, port);

    Ok(ConnectRequest {
        command: SocksCommand::Connect,
        target,
        host_label,
    })
}

pub fn encode_connect_reply(code: ReplyCode) -> [u8; 10] {
    // Minimal success/failure reply: bound addr is zeros (we don't expose local bind info).
    [
        SOCKS5_VERSION,
        code.as_u8(),
        0,
        AddressType::Ipv4 as u8,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_method_request_ok() {
        let buf = [5, 2, 0, 2];
        assert_eq!(parse_method_request(&buf).unwrap(), vec![0, 2]);
    }

    #[test]
    fn parse_method_request_too_short() {
        assert_eq!(parse_method_request(&[5]), Err(SocksError::InvalidFrame));
    }

    #[test]
    fn encode_method_response_no_auth() {
        assert_eq!(encode_method_response(AuthMethod::NoAuth), [5, 0]);
    }

    #[test]
    fn parse_auth_request_ok() {
        let buf = [1, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's'];
        let (u, p) = parse_auth_request(&buf).unwrap();
        assert_eq!(u, "user");
        assert_eq!(p, "pass");
    }

    #[test]
    fn parse_connect_ipv4() {
        let buf = [
            5, 1, 0, 1, 127, 0, 0, 1, 0x00, 0x50, // port 80
        ];
        let req = parse_connect_request(&buf).unwrap();
        assert_eq!(req.target, "127.0.0.1:80".parse().unwrap());
        assert_eq!(req.host_label, "127.0.0.1");
    }

    #[test]
    fn parse_connect_domain() {
        let domain = b"example.com";
        let mut buf = vec![5u8, 1, 0, 3, domain.len() as u8];
        buf.extend_from_slice(domain);
        buf.extend_from_slice(&[0x00, 0x50]);
        let req = parse_connect_request(&buf).unwrap();
        assert_eq!(req.host_label, "example.com");
        assert_eq!(req.target.port(), 80);
    }

    #[test]
    fn parse_connect_unsupported_cmd() {
        let buf = [5, 2, 0, 1, 127, 0, 0, 1, 0, 80];
        assert_eq!(
            parse_connect_request(&buf),
            Err(SocksError::CommandNotSupported)
        );
    }

    #[test]
    fn encode_connect_reply_success() {
        assert_eq!(encode_connect_reply(ReplyCode::Success)[1], 0);
    }
}
