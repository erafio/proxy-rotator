mod common;

use common::{
    spawn_mock_http_server, spawn_mock_tcp_echo_server, spawn_mock_udp_echo_server, MockHttpConfig,
    MockSocks5Config, MockSocks5Server,
};
use proxy_rotator::parser::{ProxyAuth, ProxyEndpoint};
use proxy_rotator::pool::{HealthUpdate, ProxyPool};
use proxy_rotator::socks5_proto::{encode_udp_datagram, parse_udp_datagram, TargetAddr};
use proxy_rotator::upstream::{
    connect_tcp_single, dial_tcp_with_failover, dial_udp_with_failover, FailoverError,
    UpstreamError,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

fn mark_all_healthy(pool: &ProxyPool) {
    for entry in pool.all_entries() {
        pool.update_health(
            entry.id,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("198.51.100.1".to_string()),
                latency_ms: 5,
                last_error: None,
            },
        );
    }
}

fn unused_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn test_connect_tcp_single_with_auth_and_domain_forwarding() {
    let echo = spawn_mock_tcp_echo_server().await;

    let mut domain_overrides = HashMap::new();
    domain_overrides.insert(
        "remote-dns.test".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );

    let mock = MockSocks5Server::spawn(MockSocks5Config {
        required_auth: Some(("alice".to_string(), "s3cr3t_pw".to_string())),
        domain_overrides,
        ..Default::default()
    })
    .await;

    let domain_target = TargetAddr::Domain("remote-dns.test".to_string(), echo.addr.port());

    let mut stream = connect_tcp_single(&mock.endpoint(), &domain_target, Duration::from_secs(2))
        .await
        .expect("authenticated SOCKS5 domain connect should succeed");

    stream.write_all(b"hello-socks5h").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"hello-socks5h");

    // Verify TargetAddr::Domain arrived intact without local DNS resolution.
    assert_eq!(mock.recorded_targets(), vec![domain_target.clone()]);

    // Verify wrong password returns ProxyFailure and redacts credentials.
    let bad_ep = mock.endpoint_with_auth(Some(ProxyAuth {
        username: "alice".to_string(),
        password: "wrong_password".to_string(),
    }));
    let err = connect_tcp_single(&bad_ep, &domain_target, Duration::from_secs(2))
        .await
        .expect_err("wrong password must fail");

    match &err {
        UpstreamError::ProxyFailure { reason, timed_out } => {
            assert!(!timed_out);
            assert!(!reason.contains("alice"));
            assert!(!reason.contains("wrong_password"));
            assert!(!reason.contains("s3cr3t_pw"));
        }
        other => panic!("expected ProxyFailure, got {other:?}"),
    }
    let formatted = format!("{err} {err:?}");
    assert!(!formatted.contains("alice"));
    assert!(!formatted.contains("wrong_password"));
    assert!(!formatted.contains("s3cr3t_pw"));
}

#[tokio::test]
async fn test_failover_3_tier_error_taxonomy() {
    let echo = spawn_mock_tcp_echo_server().await;
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port());

    // Tier 1: ProxyFailure (closed upstream port) evicts bad proxy immediately and fails over.
    {
        let dead_port = unused_loopback_port();
        let dead_ep = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: dead_port,
            auth: Some(ProxyAuth {
                username: "secret_u".to_string(),
                password: "secret_p".to_string(),
            }),
        };
        let working = MockSocks5Server::spawn(MockSocks5Config::default()).await;

        let pool = ProxyPool::new(vec![dead_ep, working.endpoint()]);
        mark_all_healthy(&pool);
        assert_eq!(pool.healthy_count(), 2);

        let working_id = pool.all_entries()[1].id;
        let res = dial_tcp_with_failover(&pool, &target, Duration::from_secs(2), 3)
            .await
            .expect("Tier 1 failure should evict dead proxy and succeed on next");
        assert_eq!(res.entry.id, working_id);
        assert_eq!(pool.healthy_count(), 1);

        let snap_json = serde_json::to_string(&pool.status_snapshot()).unwrap();
        assert!(!snap_json.contains("secret_u"));
        assert!(!snap_json.contains("secret_p"));
    }

    // Tier 2: TargetRefused(0x05) returns immediately with 0 evictions and 1 total attempt.
    {
        let refusing = MockSocks5Server::spawn(MockSocks5Config {
            forced_connect_rep: Some(0x05),
            ..Default::default()
        })
        .await;
        let working = MockSocks5Server::spawn(MockSocks5Config::default()).await;

        let pool = ProxyPool::new(vec![refusing.endpoint(), working.endpoint()]);
        mark_all_healthy(&pool);
        assert_eq!(pool.healthy_count(), 2);

        let err = dial_tcp_with_failover(&pool, &target, Duration::from_secs(2), 3)
            .await
            .expect_err("TargetRefused must not retry");
        assert_eq!(err, FailoverError::TargetRefused(0x05));
        assert_eq!(pool.healthy_count(), 2);
        assert_eq!(refusing.connect_count(), 1);
        assert_eq!(working.connect_count(), 0);
    }

    // Tier 3 (reply 0x04): retries next healthy proxy without evicting the first proxy.
    {
        let ambiguous = MockSocks5Server::spawn(MockSocks5Config {
            forced_connect_rep: Some(0x04),
            ..Default::default()
        })
        .await;
        let working = MockSocks5Server::spawn(MockSocks5Config::default()).await;

        let pool = ProxyPool::new(vec![ambiguous.endpoint(), working.endpoint()]);
        mark_all_healthy(&pool);
        let working_id = pool.all_entries()[1].id;

        let res = dial_tcp_with_failover(&pool, &target, Duration::from_secs(2), 2)
            .await
            .expect("Tier 3 failure should retry without eviction and succeed on second proxy");
        assert_eq!(res.entry.id, working_id);
        assert_eq!(pool.healthy_count(), 2);
        assert_eq!(ambiguous.connect_count(), 1);
        assert_eq!(working.connect_count(), 1);
    }

    // Tier 3 (all fail / all timed out): preserves last_rep / all_timed_out and keeps proxies healthy.
    {
        let slow1 = MockSocks5Server::spawn(MockSocks5Config {
            connect_delay: Duration::from_millis(300),
            ..Default::default()
        })
        .await;
        let slow2 = MockSocks5Server::spawn(MockSocks5Config {
            connect_delay: Duration::from_millis(300),
            ..Default::default()
        })
        .await;

        let pool = ProxyPool::new(vec![slow1.endpoint(), slow2.endpoint()]);
        mark_all_healthy(&pool);

        let err = dial_tcp_with_failover(&pool, &target, Duration::from_millis(60), 2)
            .await
            .expect_err("all slow proxies should time out");
        assert_eq!(
            err,
            FailoverError::AllAttemptsFailed {
                last_rep: None,
                all_timed_out: true
            }
        );
        assert_eq!(pool.healthy_count(), 2);
    }
}

#[tokio::test]
async fn test_udp_failover_skips_0x07_without_evicting_from_tcp_and_substitutes_unspecified_bnd() {
    let udp_echo = spawn_mock_udp_echo_server().await;

    let p1 = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: false,
        ..Default::default()
    })
    .await;
    let p2 = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: false,
        ..Default::default()
    })
    .await;
    let p3 = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: false,
        ..Default::default()
    })
    .await;
    let p4 = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: true,
        return_unspecified_udp_bnd: true,
        ..Default::default()
    })
    .await;

    let pool = ProxyPool::new(vec![
        p1.endpoint(),
        p2.endpoint(),
        p3.endpoint(),
        p4.endpoint(),
    ]);
    mark_all_healthy(&pool);
    assert_eq!(pool.healthy_count(), 4);
    let p4_id = pool.all_entries()[3].id;

    // Even with max_retries = 2, the very first dial_udp_with_failover skips all 3
    // UDP-unsupported proxies and succeeds on proxy #4.
    let res = dial_udp_with_failover(&pool, Duration::from_secs(2), 2)
        .await
        .expect("should skip all 3 0x07 proxies and succeed on #4");

    assert_eq!(res.entry.id, p4_id);
    assert_eq!(pool.healthy_count(), 4);
    assert_eq!(res.value.relay_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(res.value.relay_addr.port(), 0);

    let snap = pool.status_snapshot();
    assert_eq!(snap.proxies[0].udp_supported, Some(false));
    assert_eq!(snap.proxies[1].udp_supported, Some(false));
    assert_eq!(snap.proxies[2].udp_supported, Some(false));
    assert_eq!(snap.proxies[3].udp_supported, Some(true));

    // Confirm UDP relay actually works through the returned relay_addr while control_tcp stays open.
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_echo.addr.port());
    let req_pkt = encode_udp_datagram(&dst, b"udp-ping").unwrap();
    client_udp
        .send_to(&req_pkt, res.value.relay_addr)
        .await
        .unwrap();

    let mut recv_buf = vec![0u8; 4096];
    let (n, src) =
        tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut recv_buf))
            .await
            .expect("UDP echo should arrive")
            .unwrap();
    assert_eq!(src, res.value.relay_addr);
    let (_reply_target, payload) = parse_udp_datagram(&recv_buf[..n]).unwrap();
    assert_eq!(payload, b"udp-ping");

    drop(res.value.control_tcp);

    // Non-empty pool with zero UDP-capable proxies returns UdpNotSupported (not EmptyPool).
    let no_udp_pool = ProxyPool::new(vec![p1.endpoint(), p2.endpoint()]);
    mark_all_healthy(&no_udp_pool);
    let err = dial_udp_with_failover(&no_udp_pool, Duration::from_secs(2), 2)
        .await
        .expect_err("all-0x07 pool must return UdpNotSupported");
    assert_eq!(err, FailoverError::UdpNotSupported);
    assert_eq!(no_udp_pool.healthy_count(), 2);

    // Pre-flight Ruling 2: empty healthy pool must return EmptyPool BEFORE checking UDP candidates.
    let empty_pool = ProxyPool::new(vec![p4.endpoint()]);
    let empty_err = dial_udp_with_failover(&empty_pool, Duration::from_secs(2), 2)
        .await
        .expect_err("empty healthy pool must return EmptyPool");
    assert_eq!(empty_err, FailoverError::EmptyPool);

    let tcp_empty_err = dial_tcp_with_failover(
        &empty_pool,
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 80),
        Duration::from_secs(2),
        2,
    )
    .await
    .expect_err("empty healthy pool must return EmptyPool for TCP too");
    assert_eq!(tcp_empty_err, FailoverError::EmptyPool);
    let _ = SocketAddr::from(([127, 0, 0, 1], 0));
}

#[tokio::test]
async fn test_connect_reply_classification_and_phase_timeouts() {
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 80);

    for rep in [0x02u8, 0x05, 0x06, 0x08] {
        let mock = MockSocks5Server::spawn(MockSocks5Config {
            forced_connect_rep: Some(rep),
            ..Default::default()
        })
        .await;
        let err = connect_tcp_single(&mock.endpoint(), &target, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(err, UpstreamError::TargetRefused { rep });
    }

    for rep in [0x01u8, 0x03, 0x04] {
        let mock = MockSocks5Server::spawn(MockSocks5Config {
            forced_connect_rep: Some(rep),
            ..Default::default()
        })
        .await;
        let err = connect_tcp_single(&mock.endpoint(), &target, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            UpstreamError::AmbiguousConnect {
                rep: Some(rep),
                timed_out: false
            }
        );
    }

    let rep07 = MockSocks5Server::spawn(MockSocks5Config {
        forced_connect_rep: Some(0x07),
        ..Default::default()
    })
    .await;
    assert!(matches!(
        connect_tcp_single(&rep07.endpoint(), &target, Duration::from_secs(1)).await,
        Err(UpstreamError::ProxyFailure {
            timed_out: false,
            ..
        })
    ));

    // Phase A timeout (handshake_delay) => ProxyFailure { timed_out: true } => evicted by dial_tcp_with_failover.
    let phase_a_slow = MockSocks5Server::spawn(MockSocks5Config {
        handshake_delay: Duration::from_millis(250),
        ..Default::default()
    })
    .await;
    assert!(matches!(
        connect_tcp_single(&phase_a_slow.endpoint(), &target, Duration::from_millis(50)).await,
        Err(UpstreamError::ProxyFailure {
            timed_out: true,
            ..
        })
    ));

    let echo = spawn_mock_tcp_echo_server().await;
    let working = MockSocks5Server::spawn(MockSocks5Config::default()).await;
    let pool = ProxyPool::new(vec![phase_a_slow.endpoint(), working.endpoint()]);
    mark_all_healthy(&pool);
    let res = dial_tcp_with_failover(
        &pool,
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port()),
        Duration::from_millis(60),
        2,
    )
    .await
    .expect("Phase A timeout should evict slow proxy and succeed on next");
    assert_eq!(res.entry.id, pool.all_entries()[1].id);
    assert_eq!(pool.healthy_count(), 1);

    // Phase B timeout (connect_delay) => AmbiguousConnect { rep: None, timed_out: true }.
    let phase_b_slow = MockSocks5Server::spawn(MockSocks5Config {
        connect_delay: Duration::from_millis(250),
        ..Default::default()
    })
    .await;
    assert_eq!(
        connect_tcp_single(&phase_b_slow.endpoint(), &target, Duration::from_millis(50))
            .await
            .unwrap_err(),
        UpstreamError::AmbiguousConnect {
            rep: None,
            timed_out: true
        }
    );
}

#[tokio::test]
async fn test_udp_failover_error_budget_domain_relay_and_control_close() {
    let udp_echo = spawn_mock_udp_echo_server().await;

    // Verify UdpUnsupported(0x02) + error budget counting only ProxyFailure attempts.
    let dead_ep1 = ProxyEndpoint {
        host: "127.0.0.1".to_string(),
        port: unused_loopback_port(),
        auth: None,
    };
    let ruleset_denied_udp = MockSocks5Server::spawn(MockSocks5Config {
        forced_udp_rep: Some(0x02),
        ..Default::default()
    })
    .await;
    let dead_ep2 = ProxyEndpoint {
        host: "127.0.0.1".to_string(),
        port: unused_loopback_port(),
        auth: None,
    };
    let mut domain_overrides = HashMap::new();
    domain_overrides.insert("udp-echo.test".to_string(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let udp_ok = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: true,
        domain_overrides,
        ..Default::default()
    })
    .await;

    let pool = ProxyPool::new(vec![
        dead_ep1,
        ruleset_denied_udp.endpoint(),
        dead_ep2,
        udp_ok.endpoint(),
    ]);
    mark_all_healthy(&pool);

    let err = dial_udp_with_failover(&pool, Duration::from_secs(2), 2)
        .await
        .expect_err("2 ProxyFailures should exhaust max_retries=2 before reaching proxy #4");
    assert_eq!(
        err,
        FailoverError::AllAttemptsFailed {
            last_rep: None,
            all_timed_out: false
        }
    );
    assert_eq!(udp_ok.udp_associate_count(), 0);
    // Only the 2 dead proxies were evicted; ruleset_denied_udp + udp_ok remain healthy for TCP.
    assert_eq!(pool.healthy_count(), 2);
    assert_eq!(pool.status_snapshot().proxies[1].udp_supported, Some(false));

    // Now dial again — only udp_ok remains in next_udp_candidates(), so it succeeds!
    let res = dial_udp_with_failover(&pool, Duration::from_secs(2), 2)
        .await
        .expect("remaining UDP-capable proxy should succeed");
    assert_eq!(udp_ok.active_udp_sessions(), 1);

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let domain_dst = TargetAddr::Domain("udp-echo.test".to_string(), udp_echo.addr.port());
    let req = encode_udp_datagram(&domain_dst, b"domain-udp-payload").unwrap();
    client_udp
        .send_to(&req, res.value.relay_addr)
        .await
        .unwrap();

    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (_src, payload) = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(payload, b"domain-udp-payload");
    assert_eq!(udp_ok.recorded_udp_targets(), vec![domain_dst]);

    // Dropping control_tcp closes the mock upstream UDP session promptly.
    drop(res.value.control_tcp);
    tokio::time::timeout(Duration::from_secs(2), async {
        while udp_ok.closed_udp_sessions() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dropping control_tcp should close upstream UDP session");
    assert_eq!(udp_ok.active_udp_sessions(), 0);
}

#[tokio::test]
async fn test_mock_http_server_echo_and_fixed_ip() {
    let echo_http = spawn_mock_http_server(MockHttpConfig::default()).await;
    let fixed_http = spawn_mock_http_server(MockHttpConfig {
        fixed_ip_json: Some("198.51.100.77".to_string()),
    })
    .await;
    let socks = MockSocks5Server::spawn(MockSocks5Config::default()).await;

    let mut s1 = connect_tcp_single(
        &socks.endpoint(),
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_http.addr.port()),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    s1.write_all(b"GET /check?x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r1 = Vec::new();
    s1.read_to_end(&mut r1).await.unwrap();
    let r1_str = String::from_utf8(r1).unwrap();
    assert!(r1_str.contains("200 OK"));
    assert!(r1_str.contains("/check?x=1"));
    assert_eq!(echo_http.recorded_requests().len(), 1);
    assert_eq!(echo_http.recorded_requests()[0].uri, "/check?x=1");

    let mut s2 = connect_tcp_single(
        &socks.endpoint(),
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, fixed_http.addr.port()),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    s2.write_all(b"GET /?format=json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r2 = Vec::new();
    s2.read_to_end(&mut r2).await.unwrap();
    let r2_str = String::from_utf8(r2).unwrap();
    assert!(r2_str.contains(r#"{"ip":"198.51.100.77"}"#));
}
