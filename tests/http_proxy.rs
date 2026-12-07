mod common;

use bytes::Bytes;
use common::{
    spawn_mock_http_server, spawn_mock_tcp_echo_server, MockHttpConfig, MockSocks5Config,
    MockSocks5Server,
};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use proxy_rotator::http_proxy::{serve_http_proxy, HttpProxyConfig};
use proxy_rotator::pool::{HealthUpdate, ProxyPool};
use proxy_rotator::socks5_proto::TargetAddr;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn mark_all_healthy(pool: &ProxyPool) {
    for entry in pool.all_entries() {
        pool.update_health(
            entry.id,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("198.51.100.10".to_string()),
                latency_ms: 5,
                last_error: None,
            },
        );
    }
}

async fn spawn_http_proxy(
    pool: ProxyPool,
    cfg: HttpProxyConfig,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("HTTP proxy bind should succeed");
    let addr = listener.local_addr().expect("local_addr should succeed");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(serve_http_proxy(listener, pool, cfg, shutdown_rx));
    (addr, shutdown_tx, handle)
}

#[tokio::test]
async fn test_plain_http_keepalive_rotates_per_request_rewrites_uri_and_strips_proxy_headers() {
    let target = spawn_mock_http_server(MockHttpConfig::default()).await;
    let upstream1 = MockSocks5Server::spawn(MockSocks5Config::default()).await;
    let upstream2 = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    let pool = ProxyPool::new(vec![upstream1.endpoint(), upstream2.endpoint()]);
    mark_all_healthy(&pool);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
        pool,
        HttpProxyConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_secs(5)),
            max_retries: 2,
        },
    )
    .await;

    // Open ONE persistent TCP connection to http_proxy and reuse it for two sequential requests.
    let stream = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to HTTP proxy should succeed");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("HTTP/1.1 client handshake should succeed");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri1: hyper::Uri = format!("http://{}/first?a=1", target.addr).parse().unwrap();
    let req1 = Request::builder()
        .method(Method::GET)
        .uri(uri1)
        .header("Host", target.addr.to_string())
        .header("Proxy-Authorization", "Basic secret")
        .header("Proxy-Connection", "keep-alive")
        .header("Connection", "x-custom-hop")
        .header("x-custom-hop", "should-be-stripped")
        .header("Keep-Alive", "timeout=5")
        .header("TE", "trailers")
        .header("Upgrade", "websocket")
        .header("X-Preserve-Me", "alpha")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp1 = sender
        .send_request(req1)
        .await
        .expect("first keep-alive request should succeed");
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
    let json1: serde_json::Value = serde_json::from_slice(&body1).unwrap();
    assert_eq!(json1["method"], "GET");
    assert_eq!(json1["uri"], "/first?a=1");

    // Send a second request on the SAME persistent TCP connection.
    assert!(!sender.is_closed(), "proxy must preserve client keep-alive");
    sender.ready().await.expect("sender should remain ready");

    let uri2: hyper::Uri = format!("http://{}/second", target.addr).parse().unwrap();
    let req2 = Request::builder()
        .method(Method::POST)
        .uri(uri2)
        .header("Host", target.addr.to_string())
        .header("Proxy-Authorization", "Basic secret")
        .header("Proxy-Connection", "keep-alive")
        .body(Full::new(Bytes::from_static(b"hello")))
        .unwrap();

    let resp2 = sender
        .send_request(req2)
        .await
        .expect("second keep-alive request should succeed");
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    let json2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(json2["method"], "POST");
    assert_eq!(json2["uri"], "/second");
    assert_eq!(json2["body"], "hello");

    // Verify per-request round-robin rotation across the two SOCKS5 upstreams.
    assert_eq!(upstream1.connect_count(), 1);
    assert_eq!(upstream2.connect_count(), 1);

    // Verify origin-form URI rewriting, body delivery, and hop-by-hop header stripping at target.
    let recorded = target.recorded_requests();
    assert_eq!(recorded.len(), 2);

    assert_eq!(recorded[0].method, "GET");
    assert_eq!(recorded[0].uri, "/first?a=1");
    assert!(recorded[0]
        .headers
        .iter()
        .any(|(k, v)| k == "host" && v == &target.addr.to_string()));
    assert!(recorded[0]
        .headers
        .iter()
        .any(|(k, v)| k == "x-preserve-me" && v == "alpha"));
    for forbidden in [
        "proxy-authorization",
        "proxy-connection",
        "x-custom-hop",
        "keep-alive",
        "te",
        "upgrade",
    ] {
        assert!(
            !recorded[0].headers.iter().any(|(k, _)| k == forbidden),
            "forbidden hop-by-hop header {forbidden} reached target on req 1: {:?}",
            recorded[0].headers
        );
    }
    assert!(
        recorded[0]
            .headers
            .iter()
            .any(|(k, v)| k == "connection" && v.eq_ignore_ascii_case("close")),
        "upstream request should carry Connection: close: {:?}",
        recorded[0].headers
    );

    assert_eq!(recorded[1].method, "POST");
    assert_eq!(recorded[1].uri, "/second");
    assert_eq!(recorded[1].body, b"hello");
    for forbidden in ["proxy-authorization", "proxy-connection"] {
        assert!(
            !recorded[1].headers.iter().any(|(k, _)| k == forbidden),
            "forbidden proxy header {forbidden} reached target on req 2: {:?}",
            recorded[1].headers
        );
    }

    drop(sender);
    let _ = conn_task.await;
    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_https_connect_tunnel_round_robin_and_remote_dns() {
    let echo = spawn_mock_tcp_echo_server().await;

    let mut target_overrides = HashMap::new();
    target_overrides.insert(("example.test".to_string(), 443), echo.addr);

    let upstream1 = MockSocks5Server::spawn(MockSocks5Config {
        target_overrides: target_overrides.clone(),
        ..Default::default()
    })
    .await;
    let upstream2 = MockSocks5Server::spawn(MockSocks5Config {
        target_overrides,
        ..Default::default()
    })
    .await;

    let pool = ProxyPool::new(vec![upstream1.endpoint(), upstream2.endpoint()]);
    mark_all_healthy(&pool);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
        pool,
        HttpProxyConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_secs(5)),
            max_retries: 2,
        },
    )
    .await;

    // 1. CONNECT example.test:443 — must forward TargetAddr::Domain("example.test", 443) without local DNS.
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nProxy-Authorization: Basic secret\r\n\r\n",
            )
            .await
            .unwrap();

        let mut reader = BufReader::new(&mut client);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert_eq!(status_line, "HTTP/1.1 200 Connection Established\r\n");

        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert!(
                !line.to_ascii_lowercase().starts_with("content-length:")
                    && !line.to_ascii_lowercase().starts_with("transfer-encoding:"),
                "200 CONNECT response must not include framing header: {line:?}"
            );
            if line == "\r\n" {
                break;
            }
        }
        assert!(reader.buffer().is_empty());
        drop(reader);

        client.write_all(b"encrypted-hello-1").await.unwrap();
        client.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"encrypted-hello-1");
    }

    // 2. Second CONNECT directly to local TCP echo server IP:port to verify round-robin + IPv4 target.
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            echo.addr, echo.addr
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut reader = BufReader::new(&mut client);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert_eq!(status_line, "HTTP/1.1 200 Connection Established\r\n");
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        drop(reader);

        client.write_all(b"tunnel-payload-2").await.unwrap();
        client.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"tunnel-payload-2");
    }

    assert_eq!(upstream1.connect_count(), 1);
    assert_eq!(upstream2.connect_count(), 1);
    assert_eq!(
        upstream1.recorded_targets(),
        vec![TargetAddr::Domain("example.test".to_string(), 443)]
    );
    assert_eq!(
        upstream2.recorded_targets(),
        vec![TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port())]
    );

    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_http_error_mapping_503_502_504() {
    // 1. 0 healthy proxies -> 503 Service Unavailable (both plain HTTP and CONNECT).
    {
        let upstream = MockSocks5Server::spawn(MockSocks5Config::default()).await;
        let pool = ProxyPool::new(vec![upstream.endpoint()]);
        // Intentionally NOT marked healthy.

        let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
            pool,
            HttpProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: Some(Duration::from_secs(2)),
                max_retries: 2,
            },
        )
        .await;

        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("http://127.0.0.1:80/test")
                    .header("Host", "127.0.0.1:80")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let connect_resp = sender
            .send_request(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("example.test:443")
                    .header("Host", "example.test:443")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(connect_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let _ = shutdown_tx.send(true);
        server_handle.await.unwrap().unwrap();
    }

    // 2. Upstream REP 0x05 -> 502 Bad Gateway AND proxy remains healthy.
    {
        let refusing = MockSocks5Server::spawn(MockSocks5Config {
            forced_connect_rep: Some(0x05),
            ..Default::default()
        })
        .await;
        let pool = ProxyPool::new(vec![refusing.endpoint()]);
        mark_all_healthy(&pool);

        let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
            pool.clone(),
            HttpProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: Some(Duration::from_secs(2)),
                max_retries: 2,
            },
        )
        .await;

        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("http://127.0.0.1:9/refused")
                    .header("Host", "127.0.0.1:9")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(pool.healthy_count(), 1, "REP 0x05 must not evict proxy");

        let connect_resp = sender
            .send_request(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("127.0.0.1:9")
                    .header("Host", "127.0.0.1:9")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(connect_resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(pool.healthy_count(), 1);

        let _ = shutdown_tx.send(true);
        server_handle.await.unwrap().unwrap();
    }

    // 3. Upstream connect timeout -> 504 Gateway Timeout.
    {
        let slow = MockSocks5Server::spawn(MockSocks5Config {
            connect_delay: Duration::from_millis(300),
            ..Default::default()
        })
        .await;
        let pool = ProxyPool::new(vec![slow.endpoint()]);
        mark_all_healthy(&pool);

        let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
            pool,
            HttpProxyConfig {
                connect_timeout: Duration::from_millis(60),
                idle_timeout: Some(Duration::from_secs(2)),
                max_retries: 1,
            },
        )
        .await;

        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("http://127.0.0.1:80/slow")
                    .header("Host", "127.0.0.1:80")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);

        let connect_resp = sender
            .send_request(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("example.test:443")
                    .header("Host", "example.test:443")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(connect_resp.status(), StatusCode::GATEWAY_TIMEOUT);

        let _ = shutdown_tx.send(true);
        server_handle.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn test_chunked_post_host_fallback_idle_timeout_and_graceful_shutdown() {
    let target = spawn_mock_http_server(MockHttpConfig::default()).await;
    let upstream = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    // Also spawn a hanging HTTP target that accepts TCP and reads request but never sends response.
    let hanging_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hanging_addr = hanging_listener.local_addr().unwrap();
    let hanging_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = hanging_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let pool = ProxyPool::new(vec![upstream.endpoint()]);
    mark_all_healthy(&pool);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
        pool,
        HttpProxyConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_millis(120)),
            max_retries: 1,
        },
    )
    .await;

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Chunked POST without Content-Length (Ruling 4: Transfer-Encoding must NOT be stripped).
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(4);
    tx.send(Bytes::from_static(b"chunk-one-")).await.unwrap();
    tx.send(Bytes::from_static(b"chunk-two")).await.unwrap();
    drop(tx);
    let stream_body = MpscBody(rx);

    let chunked_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/chunked", target.addr))
        .header("Host", target.addr.to_string())
        .header("Transfer-Encoding", "chunked")
        .body(stream_body.boxed_unsync())
        .unwrap();

    let chunked_resp = sender.send_request(chunked_req).await.unwrap();
    assert_eq!(chunked_resp.status(), StatusCode::OK);
    let _ = chunked_resp.into_body().collect().await.unwrap();

    // 2. Origin-form URI with Host header fallback.
    let origin_req = Request::builder()
        .method(Method::GET)
        .uri("/origin-fallback?x=42")
        .header("Host", target.addr.to_string())
        .body(
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap();
    let origin_resp = sender.send_request(origin_req).await.unwrap();
    assert_eq!(origin_resp.status(), StatusCode::OK);
    let _ = origin_resp.into_body().collect().await.unwrap();

    let recorded = target.recorded_requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].uri, "/chunked");
    assert_eq!(recorded[0].body, b"chunk-one-chunk-two");
    assert_eq!(recorded[1].uri, "/origin-fallback?x=42");

    // 3. Upstream HTTP response wait timeout -> 504 Gateway Timeout.
    let slow_resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{hanging_addr}/hang"))
                .header("Host", hanging_addr.to_string())
                .body(
                    Empty::<Bytes>::new()
                        .map_err(|never| match never {})
                        .boxed_unsync(),
                )
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(slow_resp.status(), StatusCode::GATEWAY_TIMEOUT);

    // 4. Keep-alive client connection is still open when shutdown is signaled -> must shut down cleanly.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("serve_http_proxy should shut down promptly")
        .unwrap()
        .unwrap();

    drop(sender);
    let _ = conn_task.await;
    hanging_task.abort();
}

#[tokio::test]
async fn test_connect_idle_timeout_bad_requests_and_body_idle_timeout() {
    let echo = spawn_mock_tcp_echo_server().await;
    let upstream = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    // Target that sends response headers + first chunk, then stalls mid-body.
    let stalled_body_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_body_addr = stalled_body_listener.local_addr().unwrap();
    let stalled_body_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = stalled_body_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
                )
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let pool = ProxyPool::new(vec![upstream.endpoint()]);
    mark_all_healthy(&pool);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
        pool,
        HttpProxyConfig {
            connect_timeout: Duration::from_secs(1),
            idle_timeout: Some(Duration::from_millis(120)),
            max_retries: 1,
        },
    )
    .await;

    // 1. Stalled CONNECT tunnel closes when idle_timeout elapses.
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            echo.addr, echo.addr
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut reader = BufReader::new(&mut client);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, "HTTP/1.1 200 Connection Established\r\n");
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        drop(reader);

        // Stay silent past idle_timeout -> proxy closes the tunnel.
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("idle CONNECT tunnel should close promptly")
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    // 2. Malformed requests return 400 Bad Request without dialing upstream.
    let prior_connects = upstream.connect_count();
    {
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let bad_connect = sender
            .send_request(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("example.test")
                    .header("Host", "example.test")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_connect.status(), StatusCode::BAD_REQUEST);

        let missing_host = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("/no-host")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_host.status(), StatusCode::BAD_REQUEST);

        let bad_scheme = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("https://example.test/not-connect")
                    .header("Host", "example.test")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_scheme.status(), StatusCode::BAD_REQUEST);

        let schemeless_authority = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("example.test:443")
                    .header("Host", "example.test:443")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(schemeless_authority.status(), StatusCode::BAD_REQUEST);

        let conflicting_host = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("http://a.test/path")
                    .header("Host", "b.test")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conflicting_host.status(), StatusCode::BAD_REQUEST);

        let userinfo_host = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("http://a.test/path")
                    .header("Host", "user:pass@a.test")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(userinfo_host.status(), StatusCode::BAD_REQUEST);

        let userinfo_uri = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("http://user:pass@a.test/path")
                    .header("Host", "a.test")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(userinfo_uri.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(upstream.connect_count(), prior_connects);

    // 3. Stalled mid-body upstream HTTP response aborts stream after idle_timeout.
    {
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{stalled_body_addr}/partial"))
                    .header("Host", stalled_body_addr.to_string())
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_res = tokio::time::timeout(Duration::from_secs(2), resp.into_body().collect())
            .await
            .expect("stalled mid-body response should abort within idle timeout");
        assert!(
            body_res.is_err(),
            "incomplete chunked body must return an error"
        );
    }

    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();
    stalled_body_task.abort();
}

async fn open_connect_tunnel(proxy_addr: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();

    let mut reader = BufReader::new(&mut client);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert_eq!(status_line, "HTTP/1.1 200 Connection Established\r\n");
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
    }
    assert!(reader.buffer().is_empty());
    drop(reader);
    client
}

#[tokio::test]
async fn test_https_connect_shutdown_drains_and_does_not_leak() {
    let echo = spawn_mock_tcp_echo_server().await;
    let upstream = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    // 1. Idle open CONNECT tunnel must wait for drain timeout and abort cleanly without leaking.
    {
        let pool = ProxyPool::new(vec![upstream.endpoint()]);
        mark_all_healthy(&pool);

        let (proxy_addr, shutdown_tx, mut server_handle) = spawn_http_proxy(
            pool,
            HttpProxyConfig {
                connect_timeout: Duration::from_secs(2),
                idle_timeout: None,
                max_retries: 1,
            },
        )
        .await;

        let mut client = open_connect_tunnel(proxy_addr, echo.addr).await;
        client.write_all(b"before-shutdown").await.unwrap();
        let mut got = [0u8; 15];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"before-shutdown");

        let started = Instant::now();
        let _ = shutdown_tx.send(true);

        // Must NOT exit immediately at 0ms while the CONNECT tunnel is still active.
        assert!(
            tokio::time::timeout(Duration::from_millis(250), &mut server_handle)
                .await
                .is_err(),
            "serve_http_proxy must wait up to SHUTDOWN_DRAIN_TIMEOUT for active CONNECT tunnels"
        );

        // Must abort and finish once the 2s drain window elapses.
        tokio::time::timeout(Duration::from_secs(3), server_handle)
            .await
            .expect("serve_http_proxy must complete within drain timeout")
            .unwrap()
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(1800));

        // The tunnel task must have been aborted (not leaked): client read must see EOF promptly.
        let mut eof_buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_millis(500), client.read(&mut eof_buf))
            .await
            .expect("aborted CONNECT tunnel must close client socket without leaking")
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    // 2. CONNECT tunnel that finishes inside the drain window allows prompt clean exit.
    {
        let pool = ProxyPool::new(vec![upstream.endpoint()]);
        mark_all_healthy(&pool);

        let (proxy_addr, shutdown_tx, mut server_handle) = spawn_http_proxy(
            pool,
            HttpProxyConfig {
                connect_timeout: Duration::from_secs(2),
                idle_timeout: None,
                max_retries: 1,
            },
        )
        .await;

        let mut client = open_connect_tunnel(proxy_addr, echo.addr).await;
        client.write_all(b"open").await.unwrap();
        let mut open_ack = [0u8; 4];
        client.read_exact(&mut open_ack).await.unwrap();
        assert_eq!(&open_ack, b"open");

        let started = Instant::now();
        let _ = shutdown_tx.send(true);

        // Tunnel continues transferring briefly during the drain window.
        tokio::time::sleep(Duration::from_millis(120)).await;
        client.write_all(b"drain-ok").await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"drain-ok");
        drop(client);

        tokio::time::timeout(Duration::from_millis(800), &mut server_handle)
            .await
            .expect("serve_http_proxy should exit promptly once CONNECT tunnel closes")
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "closed CONNECT tunnel should finish before full 2s drain timeout"
        );
    }
}

#[tokio::test]
async fn test_plain_http_omitted_host_synthesis_and_ipv6_host_preservation() {
    let target = spawn_mock_http_server(MockHttpConfig::default()).await;
    let upstream = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    let pool = ProxyPool::new(vec![upstream.endpoint()]);
    mark_all_healthy(&pool);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_http_proxy(
        pool,
        HttpProxyConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_secs(2)),
            max_retries: 1,
        },
    )
    .await;

    // 1. Raw HTTP/1.1 absolute-form request omitting Host header -> proxy synthesizes Host.
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let raw_req = format!(
            "GET http://{}/synthesized?k=v HTTP/1.1\r\nConnection: close\r\n\r\n",
            target.addr
        );
        client.write_all(raw_req.as_bytes()).await.unwrap();

        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected response: {resp_str}"
        );
    }

    let recorded = target.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].uri, "/synthesized?k=v");
    assert!(
        recorded[0]
            .headers
            .iter()
            .any(|(k, v)| k == "host" && v == &target.addr.to_string()),
        "synthesized Host header missing: {:?}",
        recorded[0].headers
    );

    // 2. IPv6 [::1] absolute-form request (both with and without Host) preserves bracketed Host.
    let v6_listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .expect("IPv6 loopback bind should succeed");
    let v6_addr = v6_listener.local_addr().unwrap();
    let recorded_v6 = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let recorded_v6_clone = std::sync::Arc::clone(&recorded_v6);
    let v6_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((stream, _)) = v6_listener.accept().await else {
                break;
            };
            let rec = std::sync::Arc::clone(&recorded_v6_clone);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let rec = std::sync::Arc::clone(&rec);
                    async move {
                        let uri = req.uri().to_string();
                        let host = req
                            .headers()
                            .get(http::header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        rec.lock().unwrap().push((uri, host));
                        Ok::<_, hyper::Error>(hyper::Response::new(Full::new(Bytes::from_static(
                            b"ok",
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    for (path, extra_host) in [
        ("/v6-with-host", format!("Host: {v6_addr}\r\n")),
        ("/v6-no-host", String::new()),
    ] {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let raw_req =
            format!("GET http://{v6_addr}{path} HTTP/1.1\r\n{extra_host}Connection: close\r\n\r\n");
        client.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected IPv6 response: {resp_str}"
        );
    }

    let v6_reqs = recorded_v6.lock().unwrap().clone();
    assert_eq!(
        v6_reqs,
        vec![
            ("/v6-with-host".to_string(), v6_addr.to_string()),
            ("/v6-no-host".to_string(), v6_addr.to_string()),
        ]
    );

    v6_task.abort();
    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();
}

struct MpscBody(tokio::sync::mpsc::Receiver<Bytes>);

impl Body for MpscBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.0.poll_recv(cx) {
            std::task::Poll::Ready(Some(chunk)) => {
                std::task::Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}
