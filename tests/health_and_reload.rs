mod common;

use bytes::Bytes;
use common::{spawn_mock_http_server, MockHttpConfig, MockSocks5Config, MockSocks5Server};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use proxy_rotator::health::{
    run_health_loop, run_reload_loop, validate_health_body, HealthChecker,
};
use proxy_rotator::parser::{ProxyAuth, ProxyEndpoint};
use proxy_rotator::pool::{HealthUpdate, ProxyPool};
use proxy_rotator::socks5_proto::TargetAddr;
use rcgen::generate_simple_self_signed;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use url::Url;

#[derive(Debug, Clone)]
struct RecordedHttpsReq {
    method: String,
    uri: String,
    host: Option<String>,
}

struct MockHttpsServer {
    addr: SocketAddr,
    client_tls_config: Arc<rustls::ClientConfig>,
    request_count: Arc<AtomicUsize>,
    recorded: Arc<Mutex<Vec<RecordedHttpsReq>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for MockHttpsServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn spawn_mock_https_server<F>(
    bind_addr: &str,
    san_names: Vec<String>,
    responder: F,
) -> MockHttpsServer
where
    F: Fn(usize) -> (StatusCode, &'static str, String) + Send + Sync + 'static,
{
    let certified = generate_simple_self_signed(san_names).expect("rcgen cert should build");
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server TLS config should build");

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der).expect("add self-signed root");
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("mock HTTPS bind should succeed");
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let request_count = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let responder = Arc::new(responder);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let req_count = Arc::clone(&request_count);
    let rec = Arc::clone(&recorded);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let acceptor = acceptor.clone();
                            let req_count = Arc::clone(&req_count);
                            let rec = Arc::clone(&rec);
                            let responder = Arc::clone(&responder);
                            tokio::spawn(async move {
                                let Ok(tls) = acceptor.accept(stream).await else {
                                    return;
                                };
                                let io = TokioIo::new(tls);
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let req_count = Arc::clone(&req_count);
                                    let rec = Arc::clone(&rec);
                                    let responder = Arc::clone(&responder);
                                    async move {
                                        let idx = req_count.fetch_add(1, Ordering::SeqCst);
                                        let host = req
                                            .headers()
                                            .get(hyper::header::HOST)
                                            .and_then(|v| v.to_str().ok())
                                            .map(str::to_string);
                                        rec.lock().unwrap().push(RecordedHttpsReq {
                                            method: req.method().to_string(),
                                            uri: req.uri().to_string(),
                                            host,
                                        });
                                        let (status, ct, body) = responder(idx);
                                        Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(status)
                                                .header("content-type", ct)
                                                .body(Full::new(Bytes::from(body)))
                                                .unwrap(),
                                        )
                                    }
                                });
                                let _ = http1::Builder::new().serve_connection(io, svc).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    MockHttpsServer {
        addr,
        client_tls_config: Arc::new(client_cfg),
        request_count,
        recorded,
        shutdown_tx,
    }
}

#[test]
fn test_validate_health_body_ipify_json_and_non_json() {
    let ipify_url = Url::parse("https://api64.ipify.org?format=json").unwrap();

    assert_eq!(
        validate_health_body(
            &ipify_url,
            Some("application/json"),
            br#"{"ip":"203.0.113.7"}"#
        ),
        Ok(Some("203.0.113.7".to_string()))
    );
    assert_eq!(
        validate_health_body(
            &ipify_url,
            Some("application/json; charset=utf-8"),
            br#"{"ip":"2001:db8::1"}"#
        ),
        Ok(Some("2001:db8::1".to_string()))
    );
    assert!(validate_health_body(
        &ipify_url,
        Some("application/json"),
        br#"{"ip":"not-an-ip"}"#
    )
    .is_err());
    assert!(validate_health_body(
        &ipify_url,
        Some("text/html"),
        b"<html><body>502 Bad Gateway</body></html>"
    )
    .is_err());
    assert!(
        validate_health_body(&ipify_url, Some("application/json"), br#"{"status":"ok"}"#).is_err()
    );

    // JSON content-type without ?format=json query also validates {"ip": "..."}.
    let json_ct_url = Url::parse("https://example.com/ip").unwrap();
    assert_eq!(
        validate_health_body(
            &json_ct_url,
            Some("Application/JSON"),
            br#"{"ip":"192.0.2.5"}"#
        ),
        Ok(Some("192.0.2.5".to_string()))
    );

    // Custom non-JSON URL accepts plain HTTP 2xx text body.
    let plain_url = Url::parse("https://example.com/ok").unwrap();
    assert_eq!(
        validate_health_body(&plain_url, Some("text/plain"), b"OK"),
        Ok(None)
    );
    assert_eq!(validate_health_body(&plain_url, None, b"OK"), Ok(None));
}

#[tokio::test]
async fn test_https_health_check_over_socks5_updates_immediately_and_recovers() {
    let https = spawn_mock_https_server(
        "127.0.0.1:0",
        vec!["mock-ipify.test".to_string(), "127.0.0.1".to_string()],
        |_| {
            (
                StatusCode::OK,
                "application/json",
                r#"{"ip":"198.51.100.42"}"#.to_string(),
            )
        },
    )
    .await;

    let mut domain_overrides = HashMap::new();
    domain_overrides.insert(
        "mock-ipify.test".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );

    let live = MockSocks5Server::spawn(MockSocks5Config {
        required_auth: Some(("probe_user".to_string(), "super_secret_pw".to_string())),
        domain_overrides: domain_overrides.clone(),
        ..Default::default()
    })
    .await;

    let slow = MockSocks5Server::spawn(MockSocks5Config {
        connect_delay: Duration::from_secs(5),
        domain_overrides,
        ..Default::default()
    })
    .await;

    let url = Url::parse(&format!(
        "https://mock-ipify.test:{}/?format=json",
        https.addr.port()
    ))
    .unwrap();
    let checker = HealthChecker::with_tls_config(
        url,
        Duration::from_secs(1),
        4,
        Arc::clone(&https.client_tls_config),
    );

    // Put slow proxy first to prove probe_entries updates live proxy immediately upon completion.
    let pool = ProxyPool::new(vec![slow.endpoint(), live.endpoint()]);
    let entries = pool.all_entries();
    let slow_id = entries[0].id;
    let live_id = entries[1].id;

    let pool_clone = pool.clone();
    let checker_clone = checker.clone();
    let started = Instant::now();
    let probe_task = tokio::spawn(async move {
        checker_clone.probe_entries(&pool_clone, entries).await;
    });

    // Live proxy must become healthy within < 300ms (before the 1s slow timeout expires).
    let mut live_ready = false;
    while started.elapsed() < Duration::from_millis(300) {
        let snap = pool.status_snapshot();
        let live_view = &snap.proxies[1];
        if live_view.healthy {
            assert_eq!(live_view.exit_ip.as_deref(), Some("198.51.100.42"));
            assert_eq!(live_view.last_error, None);
            assert!(live_view.last_check_ms.is_some());
            live_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        live_ready,
        "live proxy should become healthy in < 300ms before slow proxy times out"
    );

    // Wait for slow proxy probe to time out and finish.
    probe_task.await.unwrap();
    let snap = pool.status_snapshot();
    assert_eq!(snap.healthy, 1);
    assert_eq!(snap.unhealthy, 1);
    assert!(!snap.proxies[0].healthy);
    assert!(snap.proxies[0].last_error.is_some());
    assert!(snap.proxies[1].healthy);
    assert_eq!(live.endpoint().endpoint_label(), snap.proxies[1].endpoint);

    // Verify SOCKS5 preserved TargetAddr::Domain("mock-ipify.test", port) without local DNS.
    assert_eq!(
        live.recorded_targets(),
        vec![TargetAddr::Domain(
            "mock-ipify.test".to_string(),
            https.addr.port()
        )]
    );
    let reqs = https.recorded.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].uri, "/?format=json");
    assert_eq!(
        reqs[0].host.as_deref(),
        Some(format!("mock-ipify.test:{}", https.addr.port()).as_str())
    );

    // Verify recovery via run_health_loop: proxy fails first HTTP check (503), then recovers (200).
    let flaky_https =
        spawn_mock_https_server("127.0.0.1:0", vec!["127.0.0.1".to_string()], |attempt| {
            if attempt == 0 {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    "unavailable".to_string(),
                )
            } else {
                (
                    StatusCode::OK,
                    "application/json",
                    r#"{"ip":"198.51.100.99"}"#.to_string(),
                )
            }
        })
        .await;

    let recovery_live = MockSocks5Server::spawn(MockSocks5Config::default()).await;
    let recovery_pool = ProxyPool::new(vec![recovery_live.endpoint()]);
    let recovery_id = recovery_pool.all_entries()[0].id;
    // Mark initially healthy so we observe eviction on probe 0 and recovery on probe 1.
    recovery_pool.update_health(
        recovery_id,
        HealthUpdate {
            healthy: true,
            exit_ip: Some("198.51.100.1".to_string()),
            latency_ms: 5,
            last_error: None,
        },
    );

    let recovery_url = Url::parse(&format!(
        "https://127.0.0.1:{}/?format=json",
        flaky_https.addr.port()
    ))
    .unwrap();
    let recovery_checker = HealthChecker::with_tls_config(
        recovery_url,
        Duration::from_secs(1),
        2,
        Arc::clone(&flaky_https.client_tls_config),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let loop_pool = recovery_pool.clone();
    let loop_handle = tokio::spawn(async move {
        run_health_loop(
            loop_pool,
            recovery_checker,
            Duration::from_millis(60),
            shutdown_rx,
        )
        .await;
    });

    // Wait until at least 2 requests occurred and pool recovered to healthy with 198.51.100.99.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut recovered = false;
    while Instant::now() < deadline {
        if flaky_https.request_count.load(Ordering::SeqCst) >= 2 {
            let snap = recovery_pool.status_snapshot();
            if snap.proxies[0].healthy
                && snap.proxies[0].exit_ip.as_deref() == Some("198.51.100.99")
            {
                recovered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        recovered,
        "run_health_loop should recover proxy on subsequent healthy sweep"
    );

    // Ensure bad auth redacts credentials in HealthUpdate::last_error and snapshot JSON.
    let bad_auth_ep = ProxyEndpoint {
        host: live.addr.ip().to_string(),
        port: live.addr.port(),
        auth: Some(ProxyAuth {
            username: "secret_u".to_string(),
            password: "secret_p".to_string(),
        }),
    };
    let bad_update = checker.probe_one(&bad_auth_ep).await;
    assert!(!bad_update.healthy);
    let err_str = bad_update.last_error.unwrap();
    assert!(!err_str.contains("secret_u"));
    assert!(!err_str.contains("secret_p"));
    let _ = slow_id;
    let _ = live_id;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), loop_handle)
        .await
        .expect("health loop should stop on shutdown")
        .unwrap();
}

#[tokio::test]
async fn test_https_health_check_ipv6_url_ruling3() {
    let https = spawn_mock_https_server("[::1]:0", vec!["::1".to_string()], |_| {
        (
            StatusCode::OK,
            "application/json",
            r#"{"ip":"2001:db8::42"}"#.to_string(),
        )
    })
    .await;

    let socks = MockSocks5Server::spawn(MockSocks5Config::default()).await;
    let url = Url::parse(&format!("https://[::1]:{}/?format=json", https.addr.port())).unwrap();
    let checker = HealthChecker::with_tls_config(
        url,
        Duration::from_secs(2),
        2,
        Arc::clone(&https.client_tls_config),
    );

    let update = checker.probe_one(&socks.endpoint()).await;
    assert!(
        update.healthy,
        "IPv6 HTTPS probe failed: {:?}",
        update.last_error
    );
    assert_eq!(update.exit_ip.as_deref(), Some("2001:db8::42"));
    assert_eq!(
        socks.recorded_targets(),
        vec![TargetAddr::Ipv6(
            std::net::Ipv6Addr::LOCALHOST,
            https.addr.port()
        )]
    );
}

#[tokio::test]
async fn test_hot_reload_preserves_existing_probes_new_and_survives_missing_file() {
    let https = spawn_mock_https_server("127.0.0.1:0", vec!["127.0.0.1".to_string()], |_| {
        (
            StatusCode::OK,
            "application/json",
            r#"{"ip":"198.51.100.77"}"#.to_string(),
        )
    })
    .await;

    let p1 = MockSocks5Server::spawn(MockSocks5Config::default()).await;
    let p2 = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    let dir = tempfile::tempdir().unwrap();
    let proxy_file = dir.path().join("proxies.txt");
    std::fs::write(&proxy_file, format!("{}\n", p1.proxy_line())).unwrap();

    let pool = ProxyPool::new(vec![p1.endpoint()]);
    let p1_id = pool.all_entries()[0].id;
    pool.update_health(
        p1_id,
        HealthUpdate {
            healthy: true,
            exit_ip: Some("198.51.100.1".to_string()),
            latency_ms: 8,
            last_error: None,
        },
    );
    pool.set_udp_supported(p1_id, true);

    let url = Url::parse(&format!(
        "https://127.0.0.1:{}/?format=json",
        https.addr.port()
    ))
    .unwrap();
    let checker = HealthChecker::with_tls_config(
        url,
        Duration::from_secs(2),
        4,
        Arc::clone(&https.client_tls_config),
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let reload_pool = pool.clone();
    let reload_file = proxy_file.clone();
    let reload_handle = tokio::spawn(async move {
        run_reload_loop(
            reload_pool,
            checker,
            reload_file,
            Duration::from_millis(30),
            shutdown_rx,
        )
        .await;
    });

    // Give initial poll a moment, then modify file to [P1, P2].
    tokio::time::sleep(Duration::from_millis(60)).await;
    std::fs::write(
        &proxy_file,
        format!("{}\n{}\n", p1.proxy_line(), p2.proxy_line()),
    )
    .unwrap();

    // Wait for P2 to be added AND immediately probed healthy while P1 stays uninterrupted.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut added_and_probed = false;
    while Instant::now() < deadline {
        let snap = pool.status_snapshot();
        if snap.total == 2 && snap.healthy == 2 {
            assert_eq!(snap.proxies[0].endpoint, p1.endpoint().endpoint_label());
            assert_eq!(snap.proxies[0].exit_ip.as_deref(), Some("198.51.100.1"));
            assert_eq!(snap.proxies[0].udp_supported, Some(true));
            assert_eq!(snap.proxies[1].endpoint, p2.endpoint().endpoint_label());
            assert_eq!(snap.proxies[1].exit_ip.as_deref(), Some("198.51.100.77"));
            added_and_probed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        added_and_probed,
        "reload should keep P1 healthy and probe P2 immediately"
    );
    assert_eq!(pool.all_entries()[0].id, p1_id);
    assert_eq!(
        p1.connect_count(),
        0,
        "existing P1 must not be re-probed on reload"
    );

    // Temporarily delete file (transient I/O error): pool must keep [P1, P2].
    std::fs::remove_file(&proxy_file).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let during_missing = pool.status_snapshot();
    assert_eq!(during_missing.total, 2);
    assert_eq!(during_missing.healthy, 2);

    // Overwrite file with malformed line + [P2]: P1 removed, P2 stays healthy, malformed line skipped.
    std::fs::write(
        &proxy_file,
        format!("bad:port:user:secret_reload_pw\n{}\n", p2.proxy_line()),
    )
    .unwrap();
    let remove_deadline = Instant::now() + Duration::from_secs(2);
    let mut removed_p1 = false;
    while Instant::now() < remove_deadline {
        let snap = pool.status_snapshot();
        if snap.total == 1 {
            assert_eq!(snap.healthy, 1);
            assert_eq!(snap.proxies[0].endpoint, p2.endpoint().endpoint_label());
            removed_p1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        removed_p1,
        "removing P1 should keep P2 healthy without re-probing"
    );

    // Overwrite file with empty content: pool must drop to total == 0 without crashing.
    std::fs::write(&proxy_file, "# empty now\n\n").unwrap();
    let empty_deadline = Instant::now() + Duration::from_secs(2);
    let mut dropped_to_zero = false;
    while Instant::now() < empty_deadline {
        let snap = pool.status_snapshot();
        if snap.total == 0 {
            assert_eq!(snap.healthy, 0);
            assert_eq!(snap.unhealthy, 0);
            dropped_to_zero = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(dropped_to_zero, "emptied proxy file should drain pool to 0");

    // Restore file with P2 after emptying: pool recovers to 1 healthy proxy.
    std::fs::write(&proxy_file, format!("{}\n", p2.proxy_line())).unwrap();
    let restore_deadline = Instant::now() + Duration::from_secs(2);
    let mut restored = false;
    while Instant::now() < restore_deadline {
        let snap = pool.status_snapshot();
        if snap.total == 1 && snap.healthy == 1 {
            restored = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        restored,
        "restoring proxy file after empty should recover P2 to healthy"
    );

    // Shutdown cleanly.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), reload_handle)
        .await
        .expect("reload loop should stop on shutdown")
        .unwrap();
}

#[tokio::test]
async fn test_plain_http_and_oversized_or_non_json_body_handling() {
    // Plain HTTP JSON endpoint extracts exit_ip via content-type: application/json.
    let http = spawn_mock_http_server(MockHttpConfig {
        fixed_ip_json: Some("198.51.100.123".to_string()),
    })
    .await;
    let socks = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    let json_http_url = Url::parse(&format!("http://127.0.0.1:{}/ip", http.addr.port())).unwrap();
    let json_checker = HealthChecker::new(json_http_url, Duration::from_secs(2), 2);
    let json_update = json_checker.probe_one(&socks.endpoint()).await;
    assert!(
        json_update.healthy,
        "plain HTTP JSON probe failed: {:?}",
        json_update.last_error
    );
    assert_eq!(json_update.exit_ip.as_deref(), Some("198.51.100.123"));

    let text_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let text_addr = text_listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = text_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let body = if req.uri().path() == "/huge" {
                                "x".repeat(70 * 1024)
                            } else if req.uri().path() == "/html" {
                                "<html>oops</html>".to_string()
                            } else {
                                "OK".to_string()
                            };
                            let ct = if req.uri().path() == "/html" {
                                "text/html"
                            } else {
                                "text/plain"
                            };
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", ct)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
                _ = rx.changed() => break,
            }
        }
    });

    let ok_url = Url::parse(&format!("http://127.0.0.1:{}/ok", text_addr.port())).unwrap();
    let ok_checker = HealthChecker::new(ok_url, Duration::from_secs(2), 2);
    let ok_update = ok_checker.probe_one(&socks.endpoint()).await;
    assert!(
        ok_update.healthy,
        "plain HTTP /ok failed: {:?}",
        ok_update.last_error
    );
    assert_eq!(ok_update.exit_ip, None);

    // ?format=json returning HTML 200 must fail validation.
    let html_url = Url::parse(&format!(
        "http://127.0.0.1:{}/html?format=json",
        text_addr.port()
    ))
    .unwrap();
    let html_checker = HealthChecker::new(html_url, Duration::from_secs(2), 2);
    let html_update = html_checker.probe_one(&socks.endpoint()).await;
    assert!(!html_update.healthy);
    assert!(html_update.last_error.is_some());

    // Response body larger than 64 KiB must be rejected cleanly.
    let huge_url = Url::parse(&format!("http://127.0.0.1:{}/huge", text_addr.port())).unwrap();
    let huge_checker = HealthChecker::new(huge_url, Duration::from_secs(2), 2);
    let huge_update = huge_checker.probe_one(&socks.endpoint()).await;
    assert!(!huge_update.healthy);
    assert!(huge_update
        .last_error
        .as_deref()
        .is_some_and(|e| e.contains("exceeded")));

    let _ = tx.send(true);
}
