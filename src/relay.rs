use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;
use tracing::debug;

/// Copy bytes between client and remote until either side closes or idle timeout.
///
/// Uses two 16 KiB buffers and `tokio::select!` to read whichever side has data first.
/// The idle timer resets on every successful transfer (not wall-clock session time).
pub async fn relay_bidirectional(
    mut client: TcpStream,
    mut remote: TcpStream,
    idle_timeout: Duration,
) -> std::io::Result<(u64, u64)> {
    let mut up: u64 = 0;
    let mut down: u64 = 0;
    let mut c2r_buf = vec![0u8; 16 * 1024];
    let mut r2c_buf = vec![0u8; 16 * 1024];

    loop {
        // Inner async block: one read/write pair; outer timeout wraps the whole select.
        let transfer = async {
            tokio::select! {
                res = client.read(&mut c2r_buf) => {
                    let n = res?;
                    if n == 0 {
                        // Client half-close → stop relay (typical SOCKS client behavior).
                        return Ok::<_, std::io::Error>(None);
                    }
                    remote.write_all(&c2r_buf[..n]).await?;
                    Ok(Some((n as u64, 0u64)))
                }
                res = remote.read(&mut r2c_buf) => {
                    let n = res?;
                    if n == 0 {
                        return Ok(None);
                    }
                    client.write_all(&r2c_buf[..n]).await?;
                    Ok(Some((0, n as u64)))
                }
            }
        };

        match time::timeout(idle_timeout, transfer).await {
            Ok(Ok(None)) => break, // clean EOF on either leg
            Ok(Ok(Some((u, d)))) => {
                up += u;
                down += d;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                // No bytes moved within idle_timeout → tear down (mirrors microsocks).
                debug!("relay idle timeout");
                break;
            }
        }
    }

    Ok((up, down))
}
