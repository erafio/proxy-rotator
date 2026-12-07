mod common;

use bytes::Bytes;
use common::{
    spawn_mock_http_server, spawn_mock_tcp_echo_server, MockHttpConfig, MockSocks5Config,
    MockSocks5Server,
};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use proxy_rotator::admin::{run_healthcheck_cli, serve_admin};
use proxy_rotator::config::Config;
use proxy_rotator::parser::{ProxyAuth, ProxyEndpoint};
use proxy_rotator::pool::{HealthUpdate, ProxyPool};
use proxy_rotator::socks5_proto::{encode_target_addr, read_target_addr, TargetAddr};
use proxy_rotator::{run_server, run_server_with_listeners};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use url::Url;

async fn http_get_local(addr: SocketAddr, path: &str) -> (StatusCode, Option<String>, Vec<u8>) {
    let stream = TcpStream::connect(addr)
        .await
        .expect("connect to local HTTP server should succeed");
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
        .await
        .expect("HTTP/1.1 handshake should succeed");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(http::header::HOST, addr.to_string())
        .header(http::header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    conn_task.abort();
    (status, content_type, body)
}

async fn http_post_local(addr: SocketAddr, path: &str) -> StatusCode {
    let stream = TcpStream::connect(addr)
        .await
        .expect("connect to local HTTP server should succeed");
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
        .await
        .expect("HTTP/1.1 handshake should succeed");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(http::header::HOST, addr.to_string())
        .header(http::header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    conn_task.abort();
    status
}

async fn http_get_via_proxy(proxy_addr: SocketAddr, target_url: &str) -> (StatusCode, Vec<u8>) {
    let stream = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to HTTP proxy should succeed");
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
        .await
        .expect("HTTP/1.1 proxy handshake should succeed");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let parsed = Url::parse(target_url).unwrap();
    let host_hdr = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap()),
        None => parsed.host_str().unwrap().to_string(),
    };

    let req = Request::builder()
        .method(Method::GET)
        .uri(target_url)
        .header(http::header::HOST, host_hdr)
        .body(Empty::<Bytes>::new())
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    conn_task.abort();
    (status, body)
}

fn test_config(proxy_file: PathBuf, health_url: Url) -> Config {
    let mut vars = HashMap::new();
    vars.insert("HTTP_BIND".to_string(), "127.0.0.1:0".to_string());
    vars.insert("SOCKS5_BIND".to_string(), "127.0.0.1:0".to_string());
    vars.insert("ADMIN_BIND".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "PROXY_FILE".to_string(),
        proxy_file.to_string_lossy().into_owned(),
    );
    vars.insert("HEALTH_CHECK_URL".to_string(), health_url.to_string());
    vars.insert("HEALTH_CHECK_INTERVAL_SECS".to_string(), "1".to_string());
    vars.insert("HEALTH_CHECK_TIMEOUT_SECS".to_string(), "2".to_string());
    vars.insert("RELOAD_POLL_INTERVAL_SECS".to_string(), "1".to_string());
    vars.insert("CONNECT_TIMEOUT_SECS".to_string(), "2".to_string());
    vars.insert("IDLE_TIMEOUT_SECS".to_string(), "5".to_string());
    Config::from_map(&vars).expect("test config should be valid")
}

#[tokio::test]
async fn test_admin_healthz_status_redaction_and_healthcheck_cli() {
    let endpoint = ProxyEndpoint {
        host: "192.0.2.10".to_string(),
        port: 1080,
        auth: Some(ProxyAuth {
            username: "secret_admin_user".to_string(),
            password: "secret_admin_password".to_string(),
        }),
    };
    let pool = ProxyPool::new(vec![endpoint]);
    let proxy_id = pool.all_entries()[0].id;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let admin_task = tokio::spawn(serve_admin(listener, pool.clone(), shutdown_rx));

    // 0 healthy proxies -> /healthz 503 and run_healthcheck_cli fails.
    let (status, _, _) = http_get_local(admin_addr, "/healthz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(run_healthcheck_cli(Some(admin_addr)).await.is_err());
    assert!(run_healthcheck_cli(None).await.is_err());

    let bin = env!("CARGO_BIN_EXE_proxy-rotator");
    let addr_for_503 = admin_addr.to_string();
    let fail_503_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .arg("healthcheck")
            .env("ADMIN_BIND", addr_for_503)
            .output()
    })
    .await
    .unwrap()
    .expect("running healthcheck subcommand on 503 should execute");
    assert!(
        !fail_503_out.status.success(),
        "503 /healthz must exit non-zero"
    );

    // Mark 1 authenticated proxy healthy with exit_ip and udp_supported.
    pool.update_health(
        proxy_id,
        HealthUpdate {
            healthy: true,
            exit_ip: Some("198.51.100.9".to_string()),
            latency_ms: 17,
            last_error: None,
        },
    );
    pool.set_udp_supported(proxy_id, true);

    let (status, _, _) = http_get_local(admin_addr, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    run_healthcheck_cli(Some(admin_addr))
        .await
        .expect("healthcheck CLI should pass on HTTP 200");

    // Verify 0.0.0.0:<port> maps to 127.0.0.1:<port> for Docker HEALTHCHECK.
    let wildcard_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), admin_addr.port());
    run_healthcheck_cli(Some(wildcard_v4))
        .await
        .expect("healthcheck CLI should connect to 127.0.0.1 for 0.0.0.0 bind");

    // Verify /status JSON and credential redaction.
    let (status, content_type, body) = http_get_local(admin_addr, "/status").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        content_type
            .as_deref()
            .is_some_and(|ct| ct.starts_with("application/json")),
        "unexpected content-type: {content_type:?}"
    );
    let raw_json = String::from_utf8(body).unwrap();
    assert!(!raw_json.contains("secret_admin_user"));
    assert!(!raw_json.contains("secret_admin_password"));

    let json: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(json["total"], 1);
    assert_eq!(json["healthy"], 1);
    assert_eq!(json["unhealthy"], 0);
    assert_eq!(json["proxies"][0]["endpoint"], "192.0.2.10:1080");
    assert_eq!(json["proxies"][0]["healthy"], true);
    assert_eq!(json["proxies"][0]["exit_ip"], "198.51.100.9");
    assert_eq!(json["proxies"][0]["udp_supported"], true);
    assert_eq!(json["proxies"][0]["last_check_ms"], 17);

    // Unknown route & non-GET method return 404.
    let (status, _, _) = http_get_local(admin_addr, "/unknown").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        http_post_local(admin_addr, "/healthz").await,
        StatusCode::NOT_FOUND
    );

    // Verify the compiled `proxy-rotator healthcheck` binary CLI behavior.
    let addr_str = admin_addr.to_string();
    let ok_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .arg("healthcheck")
            .env("ADMIN_BIND", addr_str)
            .output()
    })
    .await
    .unwrap()
    .expect("running healthcheck subcommand should succeed");
    assert!(
        ok_out.status.success(),
        "expected exit 0, got {:?}, stderr={}",
        ok_out.status,
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let disabled_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .arg("healthcheck")
            .env("ADMIN_BIND", "")
            .output()
    })
    .await
    .unwrap()
    .expect("running healthcheck subcommand should execute");
    assert!(
        !disabled_out.status.success(),
        "empty ADMIN_BIND must fail healthcheck"
    );
    assert!(
        !String::from_utf8_lossy(&disabled_out.stderr)
            .trim()
            .is_empty(),
        "empty ADMIN_BIND must print error to stderr"
    );

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), admin_task)
        .await
        .expect("serve_admin should exit promptly on shutdown")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_run_server_starts_serves_and_shuts_down_cleanly() {
    let health_http = spawn_mock_http_server(MockHttpConfig {
        fixed_ip_json: Some("198.51.100.77".to_string()),
    })
    .await;
    let target_http = spawn_mock_http_server(MockHttpConfig::default()).await;
    let echo = spawn_mock_tcp_echo_server().await;

    let upstream = MockSocks5Server::spawn(MockSocks5Config {
        required_auth: Some(("rotuser".to_string(), "rotpass".to_string())),
        ..Default::default()
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let proxy_file = dir.path().join("proxies.txt");
    std::fs::write(&proxy_file, format!("{}\n", upstream.proxy_line())).unwrap();

    let health_url = Url::parse(&format!("http://{}/?format=json", health_http.addr)).unwrap();
    let cfg = test_config(proxy_file, health_url);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let socks5_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks5_addr = socks5_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_handle = tokio::spawn(run_server_with_listeners(
        cfg,
        http_listener,
        socks5_listener,
        Some(admin_listener),
        shutdown_rx,
    ));

    // Wait for initial health-check sweep to mark mock upstream healthy (/healthz == 200).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (status, _, _) = http_get_local(admin_addr, "/healthz").await;
        if status == StatusCode::OK {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for /healthz == 200 (last status {status})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify /status reports exit_ip and hides credentials.
    let (status, _, body) = http_get_local(admin_addr, "/status").await;
    assert_eq!(status, StatusCode::OK);
    let raw_status = String::from_utf8(body).unwrap();
    assert!(!raw_status.contains("rotuser"));
    assert!(!raw_status.contains("rotpass"));
    let snap: serde_json::Value = serde_json::from_str(&raw_status).unwrap();
    assert_eq!(snap["total"], 1);
    assert_eq!(snap["healthy"], 1);
    assert_eq!(snap["proxies"][0]["exit_ip"], "198.51.100.77");

    // Send a plain HTTP proxy request through the HTTP proxy port.
    let target_url = format!("http://{}/smoke", target_http.addr);
    let (proxy_status, _) = http_get_via_proxy(http_addr, &target_url).await;
    assert_eq!(proxy_status, StatusCode::OK);
    assert_eq!(target_http.recorded_requests().len(), 1);

    // Send a SOCKS5 TCP CONNECT request through the SOCKS5 proxy port.
    let mut s5_client = TcpStream::connect(socks5_addr).await.unwrap();
    s5_client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut choice = [0u8; 2];
    s5_client.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00];
    encode_target_addr(
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port()),
        &mut req,
    )
    .unwrap();
    s5_client.write_all(&req).await.unwrap();
    let mut hdr = [0u8; 3];
    s5_client.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[1], 0x00);
    let _bnd = read_target_addr(&mut s5_client).await.unwrap();
    s5_client.write_all(b"ping").await.unwrap();
    s5_client.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    s5_client.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"ping");

    // Shutdown cleanly within 5s.
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("run_server_with_listeners must exit within 5s on shutdown")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_missing_proxy_file_does_not_crash_and_recovers_on_reload() {
    let health_http = spawn_mock_http_server(MockHttpConfig {
        fixed_ip_json: Some("203.0.113.5".to_string()),
    })
    .await;
    let upstream = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    let dir = tempfile::tempdir().unwrap();
    let missing_proxy_file = dir.path().join("proxies.txt");
    let health_url = Url::parse(&format!("http://{}/?format=json", health_http.addr)).unwrap();
    let cfg = test_config(missing_proxy_file.clone(), health_url);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks5_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_handle = tokio::spawn(run_server_with_listeners(
        cfg,
        http_listener,
        socks5_listener,
        Some(admin_listener),
        shutdown_rx,
    ));

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !server_handle.is_finished(),
        "server must stay alive when proxy file is missing"
    );

    let (status, _, _) = http_get_local(admin_addr, "/healthz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Create the proxy file; reload loop should pick it up and probe it to healthy.
    std::fs::write(&missing_proxy_file, format!("{}\n", upstream.proxy_line())).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (status, _, _) = http_get_local(admin_addr, "/healthz").await;
        if status == StatusCode::OK {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for hot-reload recovery"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server must exit within 5s on shutdown")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_run_server_binds_ephemeral_ports_and_shuts_down() {
    let health_http = spawn_mock_http_server(MockHttpConfig {
        fixed_ip_json: Some("198.51.100.1".to_string()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent.txt");
    let mut cfg = test_config(
        missing,
        Url::parse(&format!("http://{}/?format=json", health_http.addr)).unwrap(),
    );
    cfg.admin_bind = None;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(run_server(cfg, shutdown_rx));

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!handle.is_finished());

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("run_server must shut down within 5s")
        .unwrap()
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn test_binary_sigterm_graceful_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("proxies.txt");
    let bin = env!("CARGO_BIN_EXE_proxy-rotator");

    let mut child = Command::new(bin)
        .env("HTTP_BIND", "127.0.0.1:0")
        .env("SOCKS5_BIND", "127.0.0.1:0")
        .env("ADMIN_BIND", "")
        .env("PROXY_FILE", missing.to_string_lossy().as_ref())
        .env("HEALTH_CHECK_URL", "http://127.0.0.1:9?format=json")
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning proxy-rotator binary should succeed");

    let pid = child.id();
    let stdout = child.stdout.take().expect("stdout should be piped");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    let stdout_task = tokio::task::spawn_blocking(move || {
        let mut ready_tx = Some(ready_tx);
        let mut captured = String::new();
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if line.contains("starting proxy-rotator listeners") {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
            }
            captured.push_str(&line);
            captured.push('\n');
        }
        captured
    });

    if tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        panic!("proxy-rotator did not log startup readiness in time");
    }

    let kill_status = tokio::task::spawn_blocking(move || {
        Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
    })
    .await
    .unwrap()
    .expect("running kill -TERM should succeed");
    assert!(kill_status.success(), "kill -TERM should succeed");

    let wait_res = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await;

    let status = match wait_res {
        Ok(Ok(Ok(status))) => status,
        other => panic!("binary did not exit cleanly after SIGTERM: {other:?}"),
    };
    assert!(
        status.success(),
        "expected clean exit 0 after SIGTERM, got {status:?}"
    );

    let logs = tokio::time::timeout(Duration::from_secs(2), stdout_task)
        .await
        .expect("stdout should reach EOF after exit")
        .unwrap();
    assert!(
        logs.contains("proxy-rotator shut down cleanly"),
        "expected clean shutdown log in stdout, got:\n{logs}"
    );
}
