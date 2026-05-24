pub mod handshake;
pub mod protocol;

pub use handshake::handle_client;
pub use protocol::{
    encode_auth_response, encode_connect_reply, encode_method_response, parse_auth_request,
    parse_connect_request, parse_method_request, AuthMethod, ConnectRequest, ReplyCode,
    SocksCommand, SocksError, SocksVersion, AUTH_VERSION, SOCKS5_VERSION,
};
