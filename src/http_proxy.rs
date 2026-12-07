use crate::io_util::{configure_tcp_keepalive, copy_bidirectional_idle};
use crate::pool::ProxyPool;
use crate::socks5_proto::TargetAddr;
use crate::upstream::{dial_tcp_with_failover, DialResult, FailoverError};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, Sleep};

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

type ProxyBody = UnsyncBoxBody<Bytes, io::Error>;

/// Runtime settings for the inbound HTTP/HTTPS proxy listener.
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    pub connect_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_retries: usize,
}

/// Serve inbound HTTP/1.1 proxy requests (`CONNECT` tunnels and plain HTTP per-request rotation).
pub async fn serve_http_proxy(
    listener: TcpListener,
    pool: ProxyPool,
    cfg: HttpProxyConfig,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut conn_tasks = JoinSet::new();

    loop {
        if *shutdown.borrow() {
            break;
        }

        // Reap finished connection tasks so long-lived servers do not accumulate JoinHandles.
        while conn_tasks.try_join_next().is_some() {}

        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        configure_tcp_keepalive(&stream);
                        let pool = pool.clone();
                        let cfg = cfg.clone();
                        let mut conn_shutdown = shutdown.clone();
                        conn_tasks.spawn(async move {
                            let pending_tunnel: PendingTunnel = Arc::new(Mutex::new(None));
                            let drain_deadline = {
                                let io = TokioIo::new(stream);
                                let svc_tunnel = Arc::clone(&pending_tunnel);
                                let svc = service_fn(move |req| {
                                    handle_request(
                                        req,
                                        pool.clone(),
                                        cfg.clone(),
                                        Arc::clone(&svc_tunnel),
                                    )
                                });
                                let conn = http1::Builder::new()
                                    .preserve_header_case(true)
                                    .title_case_headers(true)
                                    .serve_connection(io, svc)
                                    .with_upgrades();
                                tokio::pin!(conn);

                                let mut drain_deadline = None;
                                tokio::select! {
                                    res = &mut conn => {
                                        if let Err(err) = res {
                                            tracing::debug!(peer = %peer_addr, error = %err, "HTTP client connection ended");
                                        }
                                    }
                                    () = wait_shutdown(&mut conn_shutdown) => {
                                        let deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
                                        drain_deadline = Some(deadline);
                                        conn.as_mut().graceful_shutdown();
                                        let _ = tokio::time::timeout_at(deadline, &mut conn).await;
                                    }
                                }
                                drain_deadline
                            };

                            let upgrade = pending_tunnel
                                .lock()
                                .unwrap_or_else(|err| err.into_inner())
                                .take();
                            if let Some(upgrade) = upgrade {
                                let tunnel_fut = run_connect_tunnel(upgrade);
                                tokio::pin!(tunnel_fut);
                                match drain_deadline {
                                    Some(deadline) => {
                                        let _ =
                                            tokio::time::timeout_at(deadline, &mut tunnel_fut).await;
                                    }
                                    None => {
                                        tokio::select! {
                                            () = &mut tunnel_fut => {}
                                            () = wait_shutdown(&mut conn_shutdown) => {
                                                let _ = tokio::time::timeout(
                                                    SHUTDOWN_DRAIN_TIMEOUT,
                                                    &mut tunnel_fut,
                                                )
                                                .await;
                                            }
                                        }
                                    }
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
                        tracing::debug!(error = %err, "transient HTTP proxy accept error");
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "HTTP proxy accept failed");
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
    conn_tasks.shutdown().await;

    Ok(())
}

struct ConnectUpgrade {
    on_upgrade: hyper::upgrade::OnUpgrade,
    upstream_stream: TcpStream,
    target: TargetAddr,
    label: String,
    idle_timeout: Option<Duration>,
}

type PendingTunnel = Arc<Mutex<Option<ConnectUpgrade>>>;

async fn handle_request(
    req: Request<Incoming>,
    pool: ProxyPool,
    cfg: HttpProxyConfig,
    pending_tunnel: PendingTunnel,
) -> Result<Response<ProxyBody>, Infallible> {
    let resp = if req.method() == Method::CONNECT {
        handle_connect(req, pool, cfg, pending_tunnel).await
    } else {
        handle_plain_http(req, pool, cfg).await
    };
    Ok(resp)
}

async fn handle_connect(
    req: Request<Incoming>,
    pool: ProxyPool,
    cfg: HttpProxyConfig,
    pending_tunnel: PendingTunnel,
) -> Response<ProxyBody> {
    let target = match parse_connect_target(req.uri()) {
        Ok(target) => target,
        Err(reason) => return text_response(StatusCode::BAD_REQUEST, reason),
    };

    let DialResult {
        entry,
        value: upstream_stream,
    } = match dial_tcp_with_failover(&pool, &target, cfg.connect_timeout, cfg.max_retries).await {
        Ok(res) => res,
        Err(err) => {
            tracing::debug!(target = %target, error = %err, "HTTPS CONNECT upstream dial failed");
            let (status, msg) = map_failover_error(&err);
            return text_response(status, msg);
        }
    };

    let upgrade = ConnectUpgrade {
        on_upgrade: hyper::upgrade::on(req),
        upstream_stream,
        target,
        label: entry.endpoint.endpoint_label(),
        idle_timeout: cfg.idle_timeout,
    };
    *pending_tunnel.lock().unwrap_or_else(|err| err.into_inner()) = Some(upgrade);

    let mut resp = Response::new(empty_body());
    *resp.status_mut() = StatusCode::OK;
    resp.extensions_mut()
        .insert(hyper::ext::ReasonPhrase::from_static(
            b"Connection Established",
        ));
    resp
}

async fn run_connect_tunnel(mut upgrade: ConnectUpgrade) {
    match upgrade.on_upgrade.await {
        Ok(upgraded) => {
            let mut upgraded = TokioIo::new(upgraded);
            if let Err(err) = copy_bidirectional_idle(
                &mut upgraded,
                &mut upgrade.upstream_stream,
                upgrade.idle_timeout,
            )
            .await
            {
                tracing::debug!(
                    upstream = %upgrade.label,
                    target = %upgrade.target,
                    error = %err,
                    "HTTPS CONNECT tunnel closed"
                );
            }
        }
        Err(err) => {
            tracing::debug!(
                upstream = %upgrade.label,
                target = %upgrade.target,
                error = %err,
                "HTTP CONNECT upgrade failed"
            );
        }
    }
}

async fn handle_plain_http(
    mut req: Request<Incoming>,
    pool: ProxyPool,
    cfg: HttpProxyConfig,
) -> Response<ProxyBody> {
    let parsed = match parse_plain_http_target(req.method(), req.uri(), req.headers()) {
        Ok(parsed) => parsed,
        Err(reason) => return text_response(StatusCode::BAD_REQUEST, reason),
    };

    let DialResult {
        entry,
        value: upstream_stream,
    } = match dial_tcp_with_failover(&pool, &parsed.target, cfg.connect_timeout, cfg.max_retries)
        .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::debug!(target = %parsed.target, error = %err, "HTTP upstream dial failed");
            let (status, msg) = map_failover_error(&err);
            return text_response(status, msg);
        }
    };

    *req.uri_mut() = parsed.origin_uri;
    *req.version_mut() = Version::HTTP_11;
    strip_hop_by_hop_headers(req.headers_mut());
    if let Some(host_val) = parsed.host_header {
        req.headers_mut().insert(http::header::HOST, host_val);
    }
    // Single-use upstream connection forces per-request rotation even across client keep-alive.
    req.headers_mut()
        .insert(http::header::CONNECTION, HeaderValue::from_static("close"));

    let label = entry.endpoint.endpoint_label();
    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .handshake(TokioIo::new(upstream_stream))
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(upstream = %label, error = %err, "upstream HTTP handshake failed");
            return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP handshake failed");
        }
    };

    let conn_label = label.clone();
    let conn_guard = AbortOnDrop(tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(
                upstream = %conn_label,
                error = %err,
                "upstream HTTP connection ended"
            );
        }
    }));

    let send_fut = sender.send_request(req);
    let mut upstream_resp = match cfg.idle_timeout {
        Some(timeout) => match tokio::time::timeout(timeout, send_fut).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                tracing::debug!(upstream = %label, error = %err, "upstream HTTP request failed");
                return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP request failed");
            }
            Err(_) => {
                tracing::debug!(
                    upstream = %label,
                    target = %parsed.target,
                    "upstream HTTP response wait timed out"
                );
                return text_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream HTTP response timed out",
                );
            }
        },
        None => match send_fut.await {
            Ok(resp) => resp,
            Err(err) => {
                tracing::debug!(upstream = %label, error = %err, "upstream HTTP request failed");
                return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP request failed");
            }
        },
    };

    strip_hop_by_hop_headers(upstream_resp.headers_mut());
    upstream_resp
        .map(|body| IdleTimeoutBody::new(body, cfg.idle_timeout, conn_guard).boxed_unsync())
}

fn parse_connect_target(uri: &Uri) -> Result<TargetAddr, &'static str> {
    if uri.scheme().is_some() || !uri.path().is_empty() || uri.query().is_some() {
        return Err("CONNECT target must be authority-form host:port");
    }
    let authority = uri
        .authority()
        .ok_or("CONNECT target missing host:port authority")?;
    if authority.as_str().contains('@') {
        return Err("CONNECT target must not contain userinfo");
    }
    let port = authority
        .port_u16()
        .filter(|&p| p != 0)
        .ok_or("CONNECT target missing valid non-zero port")?;
    TargetAddr::from_host_port(authority.host(), port)
        .map_err(|_| "CONNECT target contains invalid host")
}

struct PlainHttpTarget {
    target: TargetAddr,
    origin_uri: Uri,
    host_header: Option<HeaderValue>,
}

fn parse_plain_authority(authority: &http::uri::Authority) -> Result<TargetAddr, &'static str> {
    if authority.as_str().contains('@') {
        return Err("authority must not contain userinfo");
    }
    if authority.port_u16() == Some(0) {
        return Err("invalid port 0 in authority");
    }
    let port = authority.port_u16().unwrap_or(80);
    TargetAddr::from_host_port(authority.host(), port).map_err(|_| "invalid host in authority")
}

fn parse_host_header(headers: &HeaderMap) -> Result<Option<TargetAddr>, &'static str> {
    let mut host_iter = headers.get_all(http::header::HOST).iter();
    match (host_iter.next(), host_iter.next()) {
        (_, Some(_)) => Err("duplicate Host header"),
        (Some(val), None) => {
            let s = val.to_str().map_err(|_| "invalid Host header")?.trim();
            if s.is_empty() || s.contains('@') {
                return Err("invalid Host header");
            }
            let authority: http::uri::Authority = s.parse().map_err(|_| "malformed Host header")?;
            parse_plain_authority(&authority).map(Some)
        }
        (None, None) => Ok(None),
    }
}

fn targets_match(a: &TargetAddr, b: &TargetAddr) -> bool {
    match (a, b) {
        (TargetAddr::Ipv4(ip1, p1), TargetAddr::Ipv4(ip2, p2)) => ip1 == ip2 && p1 == p2,
        (TargetAddr::Ipv6(ip1, p1), TargetAddr::Ipv6(ip2, p2)) => ip1 == ip2 && p1 == p2,
        (TargetAddr::Domain(h1, p1), TargetAddr::Domain(h2, p2)) => {
            p1 == p2 && h1.eq_ignore_ascii_case(h2)
        }
        _ => false,
    }
}

fn parse_plain_http_target(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<PlainHttpTarget, &'static str> {
    let host_target = parse_host_header(headers)?;

    if let Some(scheme) = uri.scheme_str() {
        if !scheme.eq_ignore_ascii_case("http") {
            return Err("only http:// requests are supported; use CONNECT for HTTPS");
        }
        let authority = uri.authority().ok_or("request URI missing authority")?;
        let target = parse_plain_authority(authority)?;
        if let Some(ref hdr_target) = host_target {
            if !targets_match(&target, hdr_target) {
                return Err("Host header conflicts with request URI");
            }
        }

        let origin_uri = build_origin_uri(uri)?;
        let host_str = match authority.port_u16() {
            Some(p) => format!("{}:{p}", authority.host()),
            None => authority.host().to_string(),
        };
        let host_header = HeaderValue::from_str(&host_str).map_err(|_| "invalid authority host")?;

        Ok(PlainHttpTarget {
            target,
            origin_uri,
            host_header: Some(host_header),
        })
    } else if uri.authority().is_some() {
        Err("authority-form URI requires CONNECT")
    } else {
        let target = host_target.ok_or("request missing Host header")?;
        let origin_uri = if method == Method::OPTIONS
            && uri.path_and_query().is_some_and(|pq| pq.as_str() == "*")
        {
            Uri::from_static("*")
        } else {
            build_origin_uri(uri)?
        };

        Ok(PlainHttpTarget {
            target,
            origin_uri,
            host_header: None,
        })
    }
}

fn build_origin_uri(uri: &Uri) -> Result<Uri, &'static str> {
    let origin_str = match uri.path_and_query() {
        Some(pq) => {
            let s = pq.as_str();
            if s.is_empty() {
                "/".to_string()
            } else if s.starts_with('/') {
                s.to_string()
            } else {
                format!("/{s}")
            }
        }
        None => "/".to_string(),
    };
    origin_str
        .parse::<Uri>()
        .map_err(|_| "invalid origin-form request URI")
}

/// Strip RFC 9110 hop-by-hop and proxy headers while preserving `Transfer-Encoding` and `Content-Length`.
fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut connection_tokens: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                    if name == http::header::TRANSFER_ENCODING
                        || name == http::header::CONTENT_LENGTH
                        || name == http::header::HOST
                    {
                        continue;
                    }
                    connection_tokens.push(name);
                }
            }
        }
    }

    for name in connection_tokens {
        headers.remove(&name);
    }

    headers.remove(http::header::CONNECTION);
    headers.remove(HeaderName::from_static("proxy-connection"));
    headers.remove(http::header::PROXY_AUTHORIZATION);
    headers.remove(http::header::PROXY_AUTHENTICATE);
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(http::header::TE);
    headers.remove(http::header::TRAILER);
    headers.remove(http::header::UPGRADE);
}

fn map_failover_error(err: &FailoverError) -> (StatusCode, &'static str) {
    match err {
        FailoverError::EmptyPool => (
            StatusCode::SERVICE_UNAVAILABLE,
            "no healthy upstream proxies available",
        ),
        FailoverError::AllAttemptsFailed {
            all_timed_out: true,
            ..
        } => (StatusCode::GATEWAY_TIMEOUT, "upstream proxy timed out"),
        FailoverError::TargetRefused(_)
        | FailoverError::AllAttemptsFailed {
            all_timed_out: false,
            ..
        }
        | FailoverError::UdpNotSupported => (StatusCode::BAD_GATEWAY, "upstream proxy failed"),
    }
}

fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn text_response(status: StatusCode, msg: &'static str) -> Response<ProxyBody> {
    let mut resp = Response::new(
        Full::new(Bytes::from_static(msg.as_bytes()))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct IdleTimeoutBody {
    inner: Incoming,
    idle_timeout: Option<Duration>,
    sleep: Option<Pin<Box<Sleep>>>,
    _conn_guard: AbortOnDrop,
}

impl IdleTimeoutBody {
    fn new(inner: Incoming, idle_timeout: Option<Duration>, conn_guard: AbortOnDrop) -> Self {
        Self {
            inner,
            idle_timeout,
            sleep: None,
            _conn_guard: conn_guard,
        }
    }
}

impl Body for IdleTimeoutBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(timeout), Some(sleep)) = (self.idle_timeout, self.sleep.as_mut()) {
                    sleep.as_mut().reset(Instant::now() + timeout);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(io::Error::other(err)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if let Some(timeout) = self.idle_timeout {
                    let sleep = self
                        .sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "upstream HTTP response body idle timeout",
                        ))));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_parse_connect_target_variants() {
        assert_eq!(
            parse_connect_target(&"example.test:443".parse().unwrap()).unwrap(),
            TargetAddr::Domain("example.test".to_string(), 443)
        );
        assert_eq!(
            parse_connect_target(&"127.0.0.1:8443".parse().unwrap()).unwrap(),
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 8443)
        );
        assert_eq!(
            parse_connect_target(&"[::1]:443".parse().unwrap()).unwrap(),
            TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 443)
        );
        assert!(parse_connect_target(&"example.test".parse().unwrap()).is_err());
        assert!(parse_connect_target(&"example.test:0".parse().unwrap()).is_err());
        assert!(parse_connect_target(&"http://example.test:443".parse().unwrap()).is_err());
    }

    #[test]
    fn test_parse_plain_http_target_host_and_scheme_validation() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, HeaderValue::from_static("b.test"));
        assert!(parse_plain_http_target(
            &Method::GET,
            &"http://a.test/path".parse().unwrap(),
            &headers
        )
        .is_err());

        let mut userinfo_headers = HeaderMap::new();
        userinfo_headers.insert(
            http::header::HOST,
            HeaderValue::from_static("user:pass@a.test"),
        );
        assert!(parse_plain_http_target(
            &Method::GET,
            &"http://a.test/path".parse().unwrap(),
            &userinfo_headers
        )
        .is_err());

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(http::header::HOST, HeaderValue::from_static("a.test"));
        assert!(parse_plain_http_target(
            &Method::GET,
            &"http://user:pass@a.test/path".parse().unwrap(),
            &ok_headers
        )
        .is_err());

        let mut auth_headers = HeaderMap::new();
        auth_headers.insert(http::header::HOST, HeaderValue::from_static("a.test:443"));
        assert!(parse_plain_http_target(
            &Method::GET,
            &"a.test:443".parse().unwrap(),
            &auth_headers
        )
        .is_err());

        // Case-insensitive host & default port 80 normalization still succeed and replace Host.
        let mut norm_headers = HeaderMap::new();
        norm_headers.insert(http::header::HOST, HeaderValue::from_static("A.TEST"));
        let parsed = parse_plain_http_target(
            &Method::GET,
            &"http://a.test:80/hello?x=1".parse().unwrap(),
            &norm_headers,
        )
        .unwrap();
        assert_eq!(parsed.target, TargetAddr::Domain("a.test".to_string(), 80));
        assert_eq!(parsed.origin_uri.to_string(), "/hello?x=1");
        assert_eq!(parsed.host_header.unwrap(), "a.test:80");

        // Omitted Host header on absolute-form URI synthesizes Host, including bracketed IPv6.
        let empty_headers = HeaderMap::new();
        let omitted_host = parse_plain_http_target(
            &Method::GET,
            &"http://example.test:8080/synth".parse().unwrap(),
            &empty_headers,
        )
        .unwrap();
        assert_eq!(
            omitted_host.target,
            TargetAddr::Domain("example.test".to_string(), 8080)
        );
        assert_eq!(omitted_host.origin_uri.to_string(), "/synth");
        assert_eq!(omitted_host.host_header.unwrap(), "example.test:8080");

        let ipv6_omitted = parse_plain_http_target(
            &Method::GET,
            &"http://[::1]:8080/v6".parse().unwrap(),
            &empty_headers,
        )
        .unwrap();
        assert_eq!(
            ipv6_omitted.target,
            TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 8080)
        );
        assert_eq!(ipv6_omitted.origin_uri.to_string(), "/v6");
        assert_eq!(ipv6_omitted.host_header.unwrap(), "[::1]:8080");

        let mut ipv6_headers = HeaderMap::new();
        ipv6_headers.insert(http::header::HOST, HeaderValue::from_static("[::1]"));
        let ipv6_default = parse_plain_http_target(
            &Method::GET,
            &"http://[::1]/default-port".parse().unwrap(),
            &ipv6_headers,
        )
        .unwrap();
        assert_eq!(
            ipv6_default.target,
            TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 80)
        );
        assert_eq!(ipv6_default.origin_uri.to_string(), "/default-port");
        assert_eq!(ipv6_default.host_header.unwrap(), "[::1]");
    }

    #[test]
    fn test_strip_hop_by_hop_preserves_transfer_encoding_and_content_length() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, HeaderValue::from_static("example.com"));
        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("12"));
        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-hop-1, transfer-encoding"),
        );
        headers.insert(
            HeaderName::from_static("x-hop-1"),
            HeaderValue::from_static("secret"),
        );
        headers.insert(
            HeaderName::from_static("proxy-connection"),
            HeaderValue::from_static("keep-alive"),
        );
        headers.insert(
            http::header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        headers.insert(
            http::header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic"),
        );
        headers.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        headers.insert(http::header::TE, HeaderValue::from_static("trailers"));
        headers.insert(http::header::TRAILER, HeaderValue::from_static("Expires"));
        headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));

        strip_hop_by_hop_headers(&mut headers);

        assert_eq!(headers.get(http::header::HOST).unwrap(), "example.com");
        assert_eq!(
            headers.get(http::header::TRANSFER_ENCODING).unwrap(),
            "chunked"
        );
        assert_eq!(headers.get(http::header::CONTENT_LENGTH).unwrap(), "12");
        assert!(headers.get(http::header::CONNECTION).is_none());
        assert!(headers.get("proxy-connection").is_none());
        assert!(headers.get(http::header::PROXY_AUTHORIZATION).is_none());
        assert!(headers.get(http::header::PROXY_AUTHENTICATE).is_none());
        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get("x-hop-1").is_none());
        assert!(headers.get(http::header::TE).is_none());
        assert!(headers.get(http::header::TRAILER).is_none());
        assert!(headers.get(http::header::UPGRADE).is_none());
    }
}
