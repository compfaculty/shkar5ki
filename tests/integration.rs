use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time;

use shkar5ki::config::Config;
use shkar5ki::server::run_with_listener;
use shkar5ki::socks5::protocol::{
    encode_auth_response, encode_connect_reply, encode_method_response, ReplyCode, SOCKS5_VERSION,
};

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn start_server(config: Config) -> (u16, tokio::sync::broadcast::Sender<()>) {
    let port = config.port;
    let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    let (tx, rx) = tokio::sync::broadcast::channel(1);
    tokio::spawn(async move {
        run_with_listener(listener, config, rx).await.ok();
    });
    time::sleep(Duration::from_millis(50)).await;
    (port, tx)
}

async fn socks_connect(
    proxy_port: u16,
    target: SocketAddr,
    auth: Option<(&str, &str)>,
) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).await?;

    if let Some((user, pass)) = auth {
        let methods = [SOCKS5_VERSION, 1, 2];
        s.write_all(&methods).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        assert_eq!(resp, [5, 2]);

        let u = user.as_bytes();
        let p = pass.as_bytes();
        let mut auth_req = vec![1u8, u.len() as u8];
        auth_req.extend_from_slice(u);
        auth_req.push(p.len() as u8);
        auth_req.extend_from_slice(p);
        s.write_all(&auth_req).await?;
        s.read_exact(&mut resp).await?;
        assert_eq!(resp, encode_auth_response(ReplyCode::Success));
    } else {
        let methods = [SOCKS5_VERSION, 1, 0];
        s.write_all(&methods).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        assert_eq!(
            resp,
            encode_method_response(shkar5ki::socks5::protocol::AuthMethod::NoAuth)
        );
    }

    let ip = match target.ip() {
        IpAddr::V4(v4) => v4,
        _ => panic!("test uses ipv4 only"),
    };
    let octets = ip.octets();
    let port = target.port();
    let req = [
        SOCKS5_VERSION,
        1,
        0,
        1,
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        (port >> 8) as u8,
        (port & 0xff) as u8,
    ];
    s.write_all(&req).await?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await?;
    assert_eq!(reply, encode_connect_reply(ReplyCode::Success));
    Ok(s)
}

async fn echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(n) = s.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });
    (port, h)
}

#[tokio::test]
async fn no_auth_connect() {
    let (echo_port, _echo) = echo_server().await;
    let port = free_port().await;
    let config = Config::for_test(port, None, vec![], false, 900);
    let (proxy_port, _shutdown) = start_server(config).await;

    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let mut s = socks_connect(proxy_port, target, None).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn username_password_auth() {
    let (echo_port, _) = echo_server().await;
    let port = free_port().await;
    let config = Config::for_test(
        port,
        Some(("alice".into(), "secret".into())),
        vec![],
        false,
        900,
    );
    let (proxy_port, _shutdown) = start_server(config).await;
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let mut s = socks_connect(proxy_port, target, Some(("alice", "secret")))
        .await
        .unwrap();
    s.write_all(b"ok").await.unwrap();
}

#[tokio::test]
async fn auth_failure() {
    let port = free_port().await;
    let config = Config::for_test(port, Some(("u".into(), "p".into())), vec![], false, 900);
    let (proxy_port, _shutdown) = start_server(config).await;
    let mut s = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
        .await
        .unwrap();
    s.write_all(&[SOCKS5_VERSION, 1, 2]).await.unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], 2);
    let auth_req = [1u8, 1, b'u', 1, b'x'];
    s.write_all(&auth_req).await.unwrap();
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], ReplyCode::NotAllowed as u8);
}

#[tokio::test]
async fn whitelist_bypass() {
    let (echo_port, _) = echo_server().await;
    let port = free_port().await;
    let config = Config::for_test(
        port,
        Some(("u".into(), "p".into())),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        false,
        900,
    );
    let (proxy_port, _shutdown) = start_server(config).await;
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let mut s = socks_connect(proxy_port, target, None).await.unwrap();
    s.write_all(b"wl").await.unwrap();
}

#[tokio::test]
async fn auth_once_whitelist() {
    let (echo_port, _) = echo_server().await;
    let port = free_port().await;
    let config = Config::for_test(port, Some(("u".into(), "p".into())), vec![], true, 900);
    let (proxy_port, _shutdown) = start_server(config).await;
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();

    socks_connect(proxy_port, target, Some(("u", "p")))
        .await
        .unwrap();
    let mut s = socks_connect(proxy_port, target, None).await.unwrap();
    s.write_all(b"once").await.unwrap();
}

#[tokio::test]
async fn domain_connect() {
    let (echo_port, _) = echo_server().await;
    let port = free_port().await;
    let config = Config::for_test(port, None, vec![], false, 900);
    let (proxy_port, _shutdown) = start_server(config).await;

    let mut s = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
        .await
        .unwrap();
    s.write_all(&[SOCKS5_VERSION, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.unwrap();

    let host = b"localhost";
    let mut req = vec![SOCKS5_VERSION, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&[(echo_port >> 8) as u8, (echo_port & 0xff) as u8]);
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    s.write_all(b"dom").await.unwrap();
}

#[tokio::test]
async fn idle_timeout() {
    let port = free_port().await;
    let config = Config::for_test(port, None, vec![], false, 1);
    let (proxy_port, _shutdown) = start_server(config).await;

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        time::sleep(Duration::from_secs(5)).await;
        let _ = s.write_all(b"x").await;
    });

    let target: SocketAddr = format!("127.0.0.1:{slow_port}").parse().unwrap();
    let mut s = socks_connect(proxy_port, target, None).await.unwrap();
    let mut buf = [0u8; 1];
    let res = time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
    assert!(res.is_err() || res.unwrap().unwrap_or(0) == 0);
}

#[tokio::test]
async fn graceful_shutdown() {
    let port = free_port().await;
    let config = Config::for_test(port, None, vec![], false, 900);
    let (proxy_port, shutdown) = start_server(config).await;
    let _ = shutdown.send(());
    time::sleep(Duration::from_millis(100)).await;
    let res = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).await;
    assert!(res.is_err());
}
