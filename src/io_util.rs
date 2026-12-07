use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const COPY_BUF_SIZE: usize = 16 * 1024;
const KEEPALIVE_IDLE_SECS: u64 = 60;
const KEEPALIVE_INTERVAL_SECS: u64 = 15;

/// Configure TCP keepalive (60s idle, 15s interval) on a connected socket.
pub fn configure_tcp_keepalive(stream: &TcpStream) {
    let sock_ref = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(KEEPALIVE_IDLE_SECS))
        .with_interval(Duration::from_secs(KEEPALIVE_INTERVAL_SECS));
    if let Err(err) = sock_ref.set_tcp_keepalive(&keepalive) {
        tracing::debug!(error = %err, "failed to configure TCP keepalive");
    }
}

async fn write_and_flush_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(timeout, async {
        writer.write_all(data).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle timeout during write"))?
}

async fn shutdown_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(timeout, writer.shutdown())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle timeout during shutdown"))?
}

/// Copy bytes bidirectionally between `a` and `b` until both sides hit EOF,
/// optionally aborting with `io::ErrorKind::TimedOut` if no bytes are transferred
/// within `idle_timeout`.
pub async fn copy_bidirectional_idle<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let Some(timeout) = idle_timeout else {
        return tokio::io::copy_bidirectional(a, b).await;
    };

    let mut buf_a = vec![0u8; COPY_BUF_SIZE];
    let mut buf_b = vec![0u8; COPY_BUF_SIZE];
    let mut a_eof = false;
    let mut b_eof = false;
    let mut a_to_b = 0u64;
    let mut b_to_a = 0u64;

    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);

    while !(a_eof && b_eof) {
        tokio::select! {
            res = a.read(&mut buf_a), if !a_eof => {
                let n = res?;
                if n == 0 {
                    a_eof = true;
                    shutdown_with_timeout(b, timeout).await?;
                } else {
                    a_to_b += n as u64;
                    write_and_flush_with_timeout(b, &buf_a[..n], timeout).await?;
                    sleep.as_mut().reset(tokio::time::Instant::now() + timeout);
                }
            }
            res = b.read(&mut buf_b), if !b_eof => {
                let n = res?;
                if n == 0 {
                    b_eof = true;
                    shutdown_with_timeout(a, timeout).await?;
                } else {
                    b_to_a += n as u64;
                    write_and_flush_with_timeout(a, &buf_b[..n], timeout).await?;
                    sleep.as_mut().reset(tokio::time::Instant::now() + timeout);
                }
            }
            () = &mut sleep => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "bidirectional copy idle timeout",
                ));
            }
        }
    }

    Ok((a_to_b, b_to_a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_copy_bidirectional_idle_transfers_both_ways() {
        let (mut client, mut a_side) = tokio::io::duplex(4096);
        let (mut b_side, mut server) = tokio::io::duplex(4096);

        let pump = tokio::spawn(async move {
            copy_bidirectional_idle(&mut a_side, &mut b_side, Some(Duration::from_secs(2))).await
        });

        let client_task = tokio::spawn(async move {
            client.write_all(b"ping-from-client").await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        });

        let server_task = tokio::spawn(async move {
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            server.write_all(b"pong-from-server-123").await.unwrap();
            server.shutdown().await.unwrap();
            got
        });

        let (c_res, s_res, p_res) = tokio::join!(client_task, server_task, pump);
        assert_eq!(s_res.unwrap(), b"ping-from-client");
        assert_eq!(c_res.unwrap(), b"pong-from-server-123");
        let (a_to_b, b_to_a) = p_res.unwrap().unwrap();
        assert_eq!(a_to_b, b"ping-from-client".len() as u64);
        assert_eq!(b_to_a, b"pong-from-server-123".len() as u64);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_idle_times_out_when_stalled() {
        let (_client, mut a_side) = tokio::io::duplex(4096);
        let (mut b_side, _server) = tokio::io::duplex(4096);

        let started = Instant::now();
        let err =
            copy_bidirectional_idle(&mut a_side, &mut b_side, Some(Duration::from_millis(80)))
                .await
                .expect_err("stalled bidirectional copy should time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(500));

        // Verify active traffic resets the idle timer past the initial timeout window.
        let (mut client2, mut a2) = tokio::io::duplex(4096);
        let (mut b2, mut server2) = tokio::io::duplex(4096);
        let pump2 = tokio::spawn(async move {
            copy_bidirectional_idle(&mut a2, &mut b2, Some(Duration::from_millis(80))).await
        });

        let writer = tokio::spawn(async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                client2.write_all(b"keepalive").await.unwrap();
            }
            client2.shutdown().await.unwrap();
        });

        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            server2.read_to_end(&mut buf).await.unwrap();
            server2.shutdown().await.unwrap();
            buf
        });

        let (w_res, r_res, p_res) = tokio::join!(writer, reader, pump2);
        w_res.unwrap();
        let received = r_res.unwrap();
        assert_eq!(received, b"keepalivekeepalivekeepalivekeepalive");
        let (a_to_b, b_to_a) = p_res
            .unwrap()
            .expect("active traffic should prevent timeout");
        assert_eq!(a_to_b, received.len() as u64);
        assert_eq!(b_to_a, 0);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_idle_none_delegates_cleanly() {
        let (mut client, mut a_side) = tokio::io::duplex(1024);
        let (mut b_side, mut server) = tokio::io::duplex(1024);

        let pump =
            tokio::spawn(
                async move { copy_bidirectional_idle(&mut a_side, &mut b_side, None).await },
            );

        client.write_all(b"hello-no-timeout").await.unwrap();
        client.shutdown().await.unwrap();

        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        server.write_all(b"ack").await.unwrap();
        server.shutdown().await.unwrap();
        assert_eq!(received, b"hello-no-timeout");

        let mut ack = Vec::new();
        client.read_to_end(&mut ack).await.unwrap();
        assert_eq!(ack, b"ack");

        let (a_to_b, b_to_a) = pump.await.unwrap().unwrap();
        assert_eq!(a_to_b, b"hello-no-timeout".len() as u64);
        assert_eq!(b_to_a, b"ack".len() as u64);
    }
}
