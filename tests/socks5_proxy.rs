mod common;

use common::{
    spawn_mock_tcp_echo_server, spawn_mock_udp_echo_server, MockSocks5Config, MockSocks5Server,
};
use proxy_rotator::config::UdpPortRange;
use proxy_rotator::pool::{HealthUpdate, ProxyPool};
use proxy_rotator::socks5_proto::{
    encode_target_addr, encode_udp_datagram, parse_udp_datagram, read_target_addr, TargetAddr,
};
use proxy_rotator::socks5_proxy::{serve_socks5_proxy, Socks5ProxyConfig};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

fn mark_all_healthy(pool: &ProxyPool) {
    for entry in pool.all_entries() {
        pool.update_health(
            entry.id,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("198.51.100.20".to_string()),
                latency_ms: 5,
                last_error: None,
            },
        );
    }
}

async fn spawn_socks5_proxy(
    pool: ProxyPool,
    cfg: Socks5ProxyConfig,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("SOCKS5 proxy bind should succeed");
    let addr = listener.local_addr().expect("local_addr should succeed");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(serve_socks5_proxy(listener, pool, cfg, shutdown_rx));
    (addr, shutdown_tx, handle)
}

async fn socks5_handshake_no_auth(stream: &mut TcpStream) {
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [0x05, 0x00]);
}

async fn socks5_send_command(
    stream: &mut TcpStream,
    cmd: u8,
    target: &TargetAddr,
) -> (u8, TargetAddr) {
    let mut req = vec![0x05, cmd, 0x00];
    encode_target_addr(target, &mut req).unwrap();
    stream.write_all(&req).await.unwrap();
    stream.flush().await.unwrap();

    let mut hdr = [0u8; 3];
    stream.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], 0x05);
    let bnd = read_target_addr(stream).await.unwrap();
    (hdr[1], bnd)
}

fn find_free_udp_port_range(width: u16) -> UdpPortRange {
    for base in [39100u16, 41200, 45300, 49400] {
        let end = base + width - 1;
        let mut bound = Vec::new();
        let mut ok = true;
        for port in base..=end {
            match std::net::UdpSocket::bind(("0.0.0.0", port)) {
                Ok(sock) => bound.push(sock),
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        drop(bound);
        if ok {
            return UdpPortRange { start: base, end };
        }
    }
    panic!("could not locate free UDP port range of width {width}");
}

#[tokio::test]
async fn test_socks5_tcp_connect_round_robin_and_remote_dns() {
    let echo = spawn_mock_tcp_echo_server().await;

    let mut domain_overrides = HashMap::new();
    domain_overrides.insert(
        "remote-dns.test".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );

    let upstream1 = MockSocks5Server::spawn(MockSocks5Config {
        domain_overrides: domain_overrides.clone(),
        ..Default::default()
    })
    .await;
    let upstream2 = MockSocks5Server::spawn(MockSocks5Config {
        domain_overrides,
        ..Default::default()
    })
    .await;

    let pool = ProxyPool::new(vec![upstream1.endpoint(), upstream2.endpoint()]);
    mark_all_healthy(&pool);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_socks5_proxy(
        pool.clone(),
        Socks5ProxyConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_secs(5)),
            max_retries: 2,
            udp_advertise_ip: None,
            udp_port_range: None,
        },
    )
    .await;

    // 1. 4 TCP CONNECT requests: 2 domain (ATYP=0x03) + 2 IPv4 (ATYP=0x01) -> rotate 2/2.
    let domain_target = TargetAddr::Domain("remote-dns.test".to_string(), echo.addr.port());
    let ipv4_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port());

    for i in 0..4 {
        let target = if i % 2 == 0 {
            &domain_target
        } else {
            &ipv4_target
        };
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        socks5_handshake_no_auth(&mut client).await;
        let (rep, bnd) = socks5_send_command(&mut client, 0x01, target).await;
        assert_eq!(rep, 0x00, "CONNECT request {i} should succeed");
        assert_eq!(bnd, TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0));

        let payload = format!("socks5-tcp-{i}");
        client.write_all(payload.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload.as_bytes());
    }

    assert_eq!(upstream1.connect_count(), 2);
    assert_eq!(upstream2.connect_count(), 2);
    assert!(
        upstream1.recorded_targets().contains(&domain_target)
            || upstream2.recorded_targets().contains(&domain_target),
        "domain target must arrive at upstream with ATYP=0x03 intact"
    );
    assert_eq!(
        upstream1
            .recorded_targets()
            .iter()
            .chain(upstream2.recorded_targets().iter())
            .filter(|t| **t == domain_target)
            .count(),
        2
    );

    // 2. CMD=0x02 (BIND) returns 0x07 (Command not supported).
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        socks5_handshake_no_auth(&mut client).await;
        let (rep, _) = socks5_send_command(&mut client, 0x02, &ipv4_target).await;
        assert_eq!(rep, 0x07);
    }

    // 3. Reject auth methods that exclude 0x00 with [0x05, 0xFF].
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut choice = [0u8; 2];
        client.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [0x05, 0xFF]);
    }

    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();

    // 4. Empty pool returns 0x01 (General failure).
    {
        let empty_pool = ProxyPool::new(vec![upstream1.endpoint()]);
        // Intentionally not marked healthy.
        let (empty_addr, shutdown_tx, handle) = spawn_socks5_proxy(
            empty_pool,
            Socks5ProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: Some(Duration::from_secs(2)),
                max_retries: 2,
                udp_advertise_ip: None,
                udp_port_range: None,
            },
        )
        .await;

        let mut client = TcpStream::connect(empty_addr).await.unwrap();
        socks5_handshake_no_auth(&mut client).await;
        let (rep, _) = socks5_send_command(&mut client, 0x01, &ipv4_target).await;
        assert_eq!(rep, 0x01);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    // 5. Upstream REP=0x05 passes 0x05 straight back without evicting.
    {
        let refusing = MockSocks5Server::spawn(MockSocks5Config {
            forced_connect_rep: Some(0x05),
            ..Default::default()
        })
        .await;
        let ref_pool = ProxyPool::new(vec![refusing.endpoint()]);
        mark_all_healthy(&ref_pool);

        let (ref_addr, shutdown_tx, handle) = spawn_socks5_proxy(
            ref_pool.clone(),
            Socks5ProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: Some(Duration::from_secs(2)),
                max_retries: 3,
                udp_advertise_ip: None,
                udp_port_range: None,
            },
        )
        .await;

        let mut client = TcpStream::connect(ref_addr).await.unwrap();
        socks5_handshake_no_auth(&mut client).await;
        let (rep, _) = socks5_send_command(&mut client, 0x01, &ipv4_target).await;
        assert_eq!(rep, 0x05);
        assert_eq!(ref_pool.healthy_count(), 1, "REP 0x05 must not evict proxy");
        assert_eq!(refusing.connect_count(), 1, "REP 0x05 must not retry");

        let _ = shutdown_tx.send(true);
        handle.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn test_socks5_udp_associate_relay_skips_non_udp_upstream_and_closes_on_tcp_eof() {
    let tcp_echo = spawn_mock_tcp_echo_server().await;
    let udp_echo = spawn_mock_udp_echo_server().await;

    let mut domain_overrides = HashMap::new();
    domain_overrides.insert(
        "udp-remote.test".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );

    let tcp_only = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: false,
        ..Default::default()
    })
    .await;
    let udp_ok = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: true,
        return_unspecified_udp_bnd: true,
        domain_overrides,
        ..Default::default()
    })
    .await;

    let pool = ProxyPool::new(vec![tcp_only.endpoint(), udp_ok.endpoint()]);
    mark_all_healthy(&pool);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_socks5_proxy(
        pool.clone(),
        Socks5ProxyConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_secs(5)),
            max_retries: 2,
            udp_advertise_ip: None,
            udp_port_range: None,
        },
    )
    .await;

    // 1. Perform UDP ASSOCIATE; tcp_only returns 0x07, so rotator skips it and succeeds on udp_ok.
    let mut client_tcp = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake_no_auth(&mut client_tcp).await;
    let (rep, bnd) = socks5_send_command(
        &mut client_tcp,
        0x03,
        &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
    )
    .await;
    assert_eq!(rep, 0x00);

    let relay_addr = match bnd {
        TargetAddr::Ipv4(ip, port) => {
            assert_eq!(ip, Ipv4Addr::LOCALHOST);
            assert_ne!(port, 0);
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        other => panic!("expected IPv4 BND.ADDR, got {other:?}"),
    };

    assert_eq!(tcp_only.udp_associate_count(), 1);
    assert_eq!(udp_ok.udp_associate_count(), 1);
    assert_eq!(udp_ok.active_udp_sessions(), 1);
    assert_eq!(
        pool.healthy_count(),
        2,
        "TCP-only upstream must stay healthy for TCP"
    );
    assert_eq!(pool.status_snapshot().proxies[0].udp_supported, Some(false));
    assert_eq!(pool.status_snapshot().proxies[1].udp_supported, Some(true));

    // 2. Relay a domain-addressed (ATYP=0x03) UDP datagram and verify echo back.
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let domain_dst = TargetAddr::Domain("udp-remote.test".to_string(), udp_echo.addr.port());
    let req_pkt = encode_udp_datagram(&domain_dst, b"hello-udp-domain").unwrap();
    client_udp.send_to(&req_pkt, relay_addr).await.unwrap();

    let mut recv_buf = vec![0u8; 4096];
    let (n, src) =
        tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut recv_buf))
            .await
            .expect("UDP echo should arrive")
            .unwrap();
    assert_eq!(src, relay_addr);
    let (_echo_src, payload) = parse_udp_datagram(&recv_buf[..n]).unwrap();
    assert_eq!(payload, b"hello-udp-domain");
    assert_eq!(udp_ok.recorded_udp_targets(), vec![domain_dst.clone()]);
    assert_eq!(udp_echo.packet_count(), 1);

    // Once learned from the first valid packet, packets from a different port on 127.0.0.1 are dropped.
    let other_port_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let spoof_pkt = encode_udp_datagram(&domain_dst, b"wrong-port-after-learn").unwrap();
    other_port_udp
        .send_to(&spoof_pkt, relay_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(udp_echo.packet_count(), 1);

    // 3. Verify tcp_only still serves TCP CONNECT normally (2 requests cover both healthy proxies).
    for msg in ["still-healthy-1", "still-healthy-2"] {
        let mut tcp_client = TcpStream::connect(proxy_addr).await.unwrap();
        socks5_handshake_no_auth(&mut tcp_client).await;
        let (tcp_rep, _) = socks5_send_command(
            &mut tcp_client,
            0x01,
            &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, tcp_echo.addr.port()),
        )
        .await;
        assert_eq!(tcp_rep, 0x00);
        tcp_client.write_all(msg.as_bytes()).await.unwrap();
        tcp_client.shutdown().await.unwrap();
        let mut out = Vec::new();
        tcp_client.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, msg.as_bytes());
    }
    assert_eq!(tcp_only.connect_count(), 1);
    assert_eq!(udp_ok.connect_count(), 1);

    // 4. Dropping client's TCP control connection closes upstream TCP control connection promptly.
    drop(client_tcp);
    tokio::time::timeout(Duration::from_secs(2), async {
        while udp_ok.closed_udp_sessions() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closing client control TCP must close upstream UDP session");
    assert_eq!(udp_ok.active_udp_sessions(), 0);

    // 5. All-non-UDP pool returns 0x07 without evicting proxies.
    {
        let no_udp_pool = ProxyPool::new(vec![tcp_only.endpoint()]);
        mark_all_healthy(&no_udp_pool);
        let (no_udp_addr, no_udp_shutdown, no_udp_handle) = spawn_socks5_proxy(
            no_udp_pool.clone(),
            Socks5ProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: Some(Duration::from_secs(2)),
                max_retries: 2,
                udp_advertise_ip: None,
                udp_port_range: None,
            },
        )
        .await;

        let mut c = TcpStream::connect(no_udp_addr).await.unwrap();
        socks5_handshake_no_auth(&mut c).await;
        let (rep, _) =
            socks5_send_command(&mut c, 0x03, &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0)).await;
        assert_eq!(rep, 0x07);
        assert_eq!(no_udp_pool.healthy_count(), 1);

        let _ = no_udp_shutdown.send(true);
        no_udp_handle.await.unwrap().unwrap();
    }

    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_socks5_udp_drops_invalid_rsv_frag_and_spoofed_port_when_bound() {
    let udp_echo = spawn_mock_udp_echo_server().await;
    let udp_ok = MockSocks5Server::spawn(MockSocks5Config {
        allow_udp: true,
        ..Default::default()
    })
    .await;

    let pool = ProxyPool::new(vec![udp_ok.endpoint()]);
    mark_all_healthy(&pool);

    let port_range = find_free_udp_port_range(8);

    let (proxy_addr, shutdown_tx, server_handle) = spawn_socks5_proxy(
        pool,
        Socks5ProxyConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_millis(160)),
            max_retries: 1,
            udp_advertise_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            udp_port_range: Some(port_range),
        },
    )
    .await;

    // Bind client UDP socket upfront and advertise its exact ip:port in UDP ASSOCIATE.
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bound_port = client_udp.local_addr().unwrap().port();

    let mut client_tcp = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake_no_auth(&mut client_tcp).await;
    let (rep, bnd) = socks5_send_command(
        &mut client_tcp,
        0x03,
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, bound_port),
    )
    .await;
    assert_eq!(rep, 0x00);

    let relay_addr = match bnd {
        TargetAddr::Ipv4(ip, port) => {
            assert_eq!(ip, Ipv4Addr::LOCALHOST);
            assert!(
                port >= port_range.start && port <= port_range.end,
                "BND.PORT {port} must lie within {port_range:?}"
            );
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        other => panic!("expected IPv4 BND.ADDR, got {other:?}"),
    };

    let dst = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_echo.addr.port());
    let valid_pkt = encode_udp_datagram(&dst, b"only-valid-packet").unwrap();

    // 1. Spoofed source port (different from bound_port) must be dropped.
    let spoof_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    spoof_udp.send_to(&valid_pkt, relay_addr).await.unwrap();

    // 2. Packet with FRAG = 0x01 from pinned port must be dropped.
    let mut bad_frag = valid_pkt.clone();
    bad_frag[2] = 0x01;
    client_udp.send_to(&bad_frag, relay_addr).await.unwrap();

    // 3. Packet with RSV = 0x0001 from pinned port must be dropped.
    let mut bad_rsv = valid_pkt.clone();
    bad_rsv[1] = 0x01;
    client_udp.send_to(&bad_rsv, relay_addr).await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        udp_echo.packet_count(),
        0,
        "spoofed port, FRAG!=0, and RSV!=0 packets must all be dropped"
    );

    // 4. Valid packet from the pinned port succeeds and resets the idle timer.
    client_udp.send_to(&valid_pkt, relay_addr).await.unwrap();
    let mut recv_buf = vec![0u8; 4096];
    let (n, src) =
        tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut recv_buf))
            .await
            .expect("valid UDP packet should be echoed back")
            .unwrap();
    assert_eq!(src, relay_addr);
    let (_echo_src, payload) = parse_udp_datagram(&recv_buf[..n]).unwrap();
    assert_eq!(payload, b"only-valid-packet");
    assert_eq!(udp_echo.packet_count(), 1);

    // 5. Idle timeout tears down the UDP session and closes client_tcp + upstream control_tcp.
    let mut tcp_eof_buf = [0u8; 16];
    let eof_read = tokio::time::timeout(Duration::from_secs(2), client_tcp.read(&mut tcp_eof_buf))
        .await
        .expect("idle UDP session should close TCP control socket promptly")
        .unwrap_or(0);
    assert_eq!(eof_read, 0);

    tokio::time::timeout(Duration::from_secs(2), async {
        while udp_ok.closed_udp_sessions() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("idle UDP session teardown must close upstream association");
    assert_eq!(udp_ok.active_udp_sessions(), 0);

    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_socks5_tcp_idle_timeout_error_mapping_and_shutdown() {
    let echo = spawn_mock_tcp_echo_server().await;

    // 1. Upstream CONNECT timeout -> REP 0x04 without eviction; CONNECT idle timeout closes tunnel.
    {
        let slow = MockSocks5Server::spawn(MockSocks5Config {
            connect_delay: Duration::from_millis(250),
            ..Default::default()
        })
        .await;
        let working = MockSocks5Server::spawn(MockSocks5Config::default()).await;

        let pool_timeout = ProxyPool::new(vec![slow.endpoint()]);
        mark_all_healthy(&pool_timeout);

        let (addr_timeout, shutdown_tx, handle) = spawn_socks5_proxy(
            pool_timeout.clone(),
            Socks5ProxyConfig {
                connect_timeout: Duration::from_millis(60),
                idle_timeout: Some(Duration::from_millis(120)),
                max_retries: 1,
                udp_advertise_ip: None,
                udp_port_range: None,
            },
        )
        .await;

        let mut client = TcpStream::connect(addr_timeout).await.unwrap();
        socks5_handshake_no_auth(&mut client).await;
        let (rep, _) = socks5_send_command(
            &mut client,
            0x01,
            &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port()),
        )
        .await;
        assert_eq!(rep, 0x04, "all-timeout CONNECT must map to 0x04");
        assert_eq!(pool_timeout.healthy_count(), 1);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap().unwrap();

        // Idle timeout on established TCP CONNECT tunnel.
        let pool_ok = ProxyPool::new(vec![working.endpoint()]);
        mark_all_healthy(&pool_ok);
        let (addr_ok, shutdown_tx2, handle2) = spawn_socks5_proxy(
            pool_ok,
            Socks5ProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: Some(Duration::from_millis(120)),
                max_retries: 1,
                udp_advertise_ip: None,
                udp_port_range: None,
            },
        )
        .await;

        let mut tunnel = TcpStream::connect(addr_ok).await.unwrap();
        socks5_handshake_no_auth(&mut tunnel).await;
        let (rep_ok, _) = socks5_send_command(
            &mut tunnel,
            0x01,
            &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port()),
        )
        .await;
        assert_eq!(rep_ok, 0x00);

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut buf))
            .await
            .expect("idle TCP CONNECT tunnel should close")
            .unwrap_or(0);
        assert_eq!(n, 0);

        let _ = shutdown_tx2.send(true);
        handle2.await.unwrap().unwrap();
    }

    // 2. Ambiguous upstream failure (0x03) exhausts retries and returns 0x03 without evicting;
    //    unsupported ATYP (0x09) returns 0x08 (AddressTypeNotSupported).
    {
        let net_unreach = MockSocks5Server::spawn(MockSocks5Config {
            forced_connect_rep: Some(0x03),
            ..Default::default()
        })
        .await;
        let pool = ProxyPool::new(vec![net_unreach.endpoint()]);
        mark_all_healthy(&pool);

        let (proxy_addr, shutdown_tx, handle) = spawn_socks5_proxy(
            pool.clone(),
            Socks5ProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: Some(Duration::from_secs(2)),
                max_retries: 2,
                udp_advertise_ip: None,
                udp_port_range: None,
            },
        )
        .await;

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        socks5_handshake_no_auth(&mut client).await;
        let (rep, _) = socks5_send_command(
            &mut client,
            0x01,
            &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.addr.port()),
        )
        .await;
        assert_eq!(rep, 0x03);
        assert_eq!(pool.healthy_count(), 1);

        let mut bad_atyp_client = TcpStream::connect(proxy_addr).await.unwrap();
        socks5_handshake_no_auth(&mut bad_atyp_client).await;
        bad_atyp_client
            .write_all(&[0x05, 0x01, 0x00, 0x09, 0x00])
            .await
            .unwrap();
        let mut hdr = [0u8; 3];
        bad_atyp_client.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x05);
        assert_eq!(hdr[1], 0x08);
        let _ = read_target_addr(&mut bad_atyp_client).await.unwrap();

        let _ = shutdown_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    // 3. Shutdown terminates active UDP association promptly.
    {
        let udp_ok = MockSocks5Server::spawn(MockSocks5Config {
            allow_udp: true,
            ..Default::default()
        })
        .await;
        let pool = ProxyPool::new(vec![udp_ok.endpoint()]);
        mark_all_healthy(&pool);

        let (proxy_addr, shutdown_tx, server_handle) = spawn_socks5_proxy(
            pool,
            Socks5ProxyConfig {
                connect_timeout: Duration::from_secs(1),
                idle_timeout: None,
                max_retries: 1,
                udp_advertise_ip: None,
                udp_port_range: None,
            },
        )
        .await;

        let mut client_tcp = TcpStream::connect(proxy_addr).await.unwrap();
        socks5_handshake_no_auth(&mut client_tcp).await;
        let (rep, _) = socks5_send_command(
            &mut client_tcp,
            0x03,
            &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        )
        .await;
        assert_eq!(rep, 0x00);
        assert_eq!(udp_ok.active_udp_sessions(), 1);

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), server_handle)
            .await
            .expect("serve_socks5_proxy should shut down promptly")
            .unwrap()
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while udp_ok.closed_udp_sessions() < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("shutdown should close upstream UDP session");
    }
}
