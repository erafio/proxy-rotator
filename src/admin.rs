use crate::io_util::configure_tcp_keepalive;
use crate::pool::ProxyPool;
use crate::wait_shutdown;
use bytes::Bytes;
use http::header::HeaderValue;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Serve the lightweight admin HTTP endpoints (`GET /healthz`, `GET /status`) until `shutdown` signals.
pub async fn serve_admin(
    listener: TcpListener,
    pool: ProxyPool,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut conn_tasks = JoinSet::new();

    loop {
        if *shutdown.borrow() {
            break;
        }

        while conn_tasks.try_join_next().is_some() {}

        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        configure_tcp_keepalive(&stream);
                        let pool = pool.clone();
                        let mut conn_shutdown = shutdown.clone();
                        conn_tasks.spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_admin_request(req, pool.clone())
                            });
                            let conn = http1::Builder::new().serve_connection(io, svc);
                            tokio::pin!(conn);

                            tokio::select! {
                                res = &mut conn => {
                                    if let Err(err) = res {
                                        tracing::debug!(peer = %peer_addr, error = %err, "admin HTTP connection ended");
                                    }
                                }
                                () = wait_shutdown(&mut conn_shutdown) => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut conn).await;
                                }
                            }
                        });
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        tracing::debug!(error = %err, "transient admin accept error");
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "admin HTTP accept failed");
                        return Err(err);
                    }
                }
            }
            () = wait_shutdown(&mut shutdown) => {
                break;
            }
        }
    }

    let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    conn_tasks.abort_all();

    Ok(())
}

async fn handle_admin_request(
    req: Request<Incoming>,
    pool: ProxyPool,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let resp = match (req.method(), req.uri().path()) {
        (&Method::GET, "/healthz") => {
            if pool.healthy_count() > 0 {
                text_response(StatusCode::OK, "ok\n")
            } else {
                text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "no healthy upstream proxies\n",
                )
            }
        }
        (&Method::GET, "/status") => {
            let snapshot = pool.status_snapshot();
            match serde_json::to_vec(&snapshot) {
                Ok(body) => json_response(StatusCode::OK, body),
                Err(err) => {
                    tracing::error!(error = %err, "failed to serialize status snapshot");
                    text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to serialize status\n",
                    )
                }
            }
        }
        _ => text_response(StatusCode::NOT_FOUND, "not found\n"),
    };

    Ok(resp)
}

fn text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Probe local `/healthz` over HTTP/1.1 with a 3-second timeout for container `HEALTHCHECK`.
pub async fn run_healthcheck_cli(admin_bind: Option<SocketAddr>) -> Result<(), String> {
    let Some(bind) = admin_bind else {
        return Err("ADMIN_BIND is empty; admin health endpoint is disabled".to_string());
    };

    let target = healthcheck_target_addr(bind);
    let fut = async move {
        let stream = TcpStream::connect(target)
            .await
            .map_err(|e| format!("failed to connect to {target}: {e}"))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| format!("HTTP handshake with {target} failed: {e}"))?;

        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let req = Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .header(http::header::HOST, target.to_string())
            .header(http::header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| format!("failed to build healthcheck request: {e}"))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("healthcheck request to {target} failed: {e}"))?;

        if resp.status() == StatusCode::OK {
            Ok(())
        } else {
            Err(format!(
                "healthcheck returned HTTP {}",
                resp.status().as_u16()
            ))
        }
    };

    match tokio::time::timeout(HEALTHCHECK_TIMEOUT, fut).await {
        Ok(res) => res,
        Err(_) => Err(format!(
            "healthcheck to {target} timed out after {}s",
            HEALTHCHECK_TIMEOUT.as_secs()
        )),
    }
}

fn healthcheck_target_addr(bind: SocketAddr) -> SocketAddr {
    if bind.ip().is_unspecified() {
        let loopback = match bind {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        SocketAddr::new(loopback, bind.port())
    } else {
        bind
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_healthcheck_target_addr_maps_unspecified_to_loopback() {
        assert_eq!(
            healthcheck_target_addr("0.0.0.0:9090".parse().unwrap()),
            "127.0.0.1:9090".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            healthcheck_target_addr("[::]:9090".parse().unwrap()),
            "[::1]:9090".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            healthcheck_target_addr("127.0.0.1:9091".parse().unwrap()),
            "127.0.0.1:9091".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            healthcheck_target_addr("[::1]:9091".parse().unwrap()),
            "[::1]:9091".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            healthcheck_target_addr("10.1.2.3:9092".parse().unwrap()),
            "10.1.2.3:9092".parse::<SocketAddr>().unwrap()
        );
    }
}
