use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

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

struct IdleTrackedStream<'a, S> {
    inner: &'a mut S,
    start: tokio::time::Instant,
    last_activity_us: Arc<AtomicU64>,
}

impl<'a, S> IdleTrackedStream<'a, S> {
    fn new(
        inner: &'a mut S,
        start: tokio::time::Instant,
        last_activity_us: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner,
            start,
            last_activity_us,
        }
    }

    fn record_activity(&self) {
        let elapsed_us = tokio::time::Instant::now()
            .saturating_duration_since(self.start)
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        self.last_activity_us
            .fetch_max(elapsed_us, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTrackedStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.record_activity();
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTrackedStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll {
            if n > 0 {
                self.record_activity();
            }
        }
        poll
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = poll {
            if n > 0 {
                self.record_activity();
            }
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

fn idle_deadline(
    start: tokio::time::Instant,
    last_activity_us: u64,
    timeout: Duration,
) -> Option<tokio::time::Instant> {
    start
        .checked_add(Duration::from_micros(last_activity_us))?
        .checked_add(timeout)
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

    let start = tokio::time::Instant::now();
    let Some(initial_deadline) = idle_deadline(start, 0, timeout) else {
        return tokio::io::copy_bidirectional(a, b).await;
    };

    let last_activity_us = Arc::new(AtomicU64::new(0));
    let mut wrapped_a = IdleTrackedStream::new(a, start, Arc::clone(&last_activity_us));
    let mut wrapped_b = IdleTrackedStream::new(b, start, Arc::clone(&last_activity_us));

    let copy_fut = tokio::io::copy_bidirectional(&mut wrapped_a, &mut wrapped_b);
    tokio::pin!(copy_fut);

    let sleep_fut = tokio::time::sleep_until(initial_deadline);
    tokio::pin!(sleep_fut);

    loop {
        tokio::select! {
            biased;
            res = &mut copy_fut => return res,
            () = &mut sleep_fut => {
                let last_us = last_activity_us.load(Ordering::Relaxed);
                let Some(deadline) = idle_deadline(start, last_us, timeout) else {
                    return copy_fut.await;
                };
                if tokio::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "bidirectional copy idle timeout",
                    ));
                }
                sleep_fut.as_mut().reset(deadline);
            }
        }
    }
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

    #[tokio::test]
    async fn test_copy_bidirectional_idle_full_duplex_under_backpressure() {
        let (mut client, mut a_side) = tokio::io::duplex(64);
        let (mut b_side, mut server) = tokio::io::duplex(64);

        let payload_a = vec![b'A'; 512];
        let payload_b = vec![b'B'; 512];

        let pump = tokio::spawn(async move {
            copy_bidirectional_idle(&mut a_side, &mut b_side, Some(Duration::from_millis(200)))
                .await
        });

        let expected_a = payload_a.clone();
        let expected_b = payload_b.clone();

        let client_task = tokio::spawn(async move {
            client.write_all(&payload_a).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected_b);
        });

        let server_task = tokio::spawn(async move {
            server.write_all(&payload_b).await.unwrap();
            server.shutdown().await.unwrap();
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected_a);
        });

        let (c_res, s_res, p_res) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(client_task, server_task, pump)
        })
        .await
        .expect("full-duplex transfer under backpressure must not deadlock");

        c_res.unwrap();
        s_res.unwrap();
        let (a_to_b, b_to_a) = p_res
            .unwrap()
            .expect("full-duplex copy must complete without idle timeout");
        assert_eq!(a_to_b, 512);
        assert_eq!(b_to_a, 512);
    }
}
