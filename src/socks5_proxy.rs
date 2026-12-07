use crate::config::UdpPortRange;
use crate::io_util::{configure_tcp_keepalive, copy_bidirectional_idle};
use crate::pool::ProxyPool;
use crate::socks5_proto::{
    parse_udp_datagram, read_target_addr, write_reply, ProtoError, Socks5Command, Socks5Reply,
    TargetAddr,
};
use crate::upstream::{
    dial_tcp_with_failover, dial_udp_with_failover, DialResult, FailoverError, UdpAssociation,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const UDP_BUFFER_SIZE: usize = 65535;

static UDP_RANGE_CURSOR: AtomicUsize = AtomicUsize::new(0);

/// Runtime settings for the inbound SOCKS5 proxy listener.
#[derive(Debug, Clone)]
pub struct Socks5ProxyConfig {
    pub connect_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_retries: usize,
    pub udp_advertise_ip: Option<IpAddr>,
    pub udp_port_range: Option<UdpPortRange>,
}

/// Serve inbound SOCKS5 clients (`CONNECT` and conditional `UDP ASSOCIATE`) until `shutdown` signals.
pub async fn serve_socks5_proxy(
    listener: TcpListener,
    pool: ProxyPool,
    cfg: Socks5ProxyConfig,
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
                        let conn_shutdown = shutdown.clone();
                        conn_tasks.spawn(async move {
                            if let Err(err) = handle_client(stream, peer_addr, pool, cfg, conn_shutdown).await {
                                tracing::debug!(peer = %peer_addr, error = %err, "SOCKS5 client connection ended");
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
                        tracing::debug!(error = %err, "transient SOCKS5 proxy accept error");
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "SOCKS5 proxy accept failed");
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

async fn handle_client(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    pool: ProxyPool,
    cfg: Socks5ProxyConfig,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    if !negotiate_no_auth(&mut stream, &mut shutdown).await? {
        return Ok(());
    }

    let mut req_hdr = [0u8; 3];
    if !read_exact_or_shutdown(&mut stream, &mut req_hdr, &mut shutdown).await? {
        return Ok(());
    }
    if req_hdr[0] != SOCKS_VERSION {
        return Ok(());
    }

    let Some(target) = read_request_target(&mut stream, &mut shutdown).await? else {
        return Ok(());
    };

    if req_hdr[2] != 0x00 {
        write_reply(
            &mut stream,
            Socks5Reply::GeneralFailure.as_byte(),
            &unspecified_ipv4(),
        )
        .await?;
        return Ok(());
    }

    match Socks5Command::from_byte(req_hdr[1]) {
        Some(Socks5Command::Connect) => handle_connect(stream, target, pool, cfg, shutdown).await,
        Some(Socks5Command::UdpAssociate) => {
            handle_udp_associate(stream, peer_addr, target, pool, cfg, shutdown).await
        }
        Some(Socks5Command::Bind) | None => {
            write_reply(
                &mut stream,
                Socks5Reply::CommandNotSupported.as_byte(),
                &unspecified_ipv4(),
            )
            .await
        }
    }
}

async fn read_exact_or_shutdown(
    stream: &mut TcpStream,
    buf: &mut [u8],
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<bool> {
    let res = tokio::select! {
        res = stream.read_exact(buf) => res,
        () = wait_shutdown(shutdown) => return Ok(false),
    };
    match res {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

async fn read_request_target(
    stream: &mut TcpStream,
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<Option<TargetAddr>> {
    let res = tokio::select! {
        res = read_target_addr(stream) => res,
        () = wait_shutdown(shutdown) => return Ok(None),
    };

    match res {
        Ok(target) => Ok(Some(target)),
        Err(ProtoError::UnsupportedAtyp(_)) => {
            write_reply(
                stream,
                Socks5Reply::AddressTypeNotSupported.as_byte(),
                &unspecified_ipv4(),
            )
            .await?;
            Ok(None)
        }
        Err(ProtoError::InvalidDomain(_)) => {
            write_reply(
                stream,
                Socks5Reply::GeneralFailure.as_byte(),
                &unspecified_ipv4(),
            )
            .await?;
            Ok(None)
        }
        Err(ProtoError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(ProtoError::Io(err)) => Err(err),
        Err(ProtoError::Truncated | ProtoError::InvalidUdpHeader(_)) => Ok(None),
    }
}

async fn negotiate_no_auth(
    stream: &mut TcpStream,
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<bool> {
    let mut greet_hdr = [0u8; 2];
    if !read_exact_or_shutdown(stream, &mut greet_hdr, shutdown).await? {
        return Ok(false);
    }
    if greet_hdr[0] != SOCKS_VERSION {
        return Ok(false);
    }

    let nmethods = greet_hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if nmethods > 0 && !read_exact_or_shutdown(stream, &mut methods, shutdown).await? {
        return Ok(false);
    }

    if !methods.contains(&AUTH_NONE) {
        stream
            .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
            .await?;
        stream.flush().await?;
        return Ok(false);
    }

    stream.write_all(&[SOCKS_VERSION, AUTH_NONE]).await?;
    stream.flush().await?;
    Ok(true)
}

async fn handle_connect(
    mut client_stream: TcpStream,
    target: TargetAddr,
    pool: ProxyPool,
    cfg: Socks5ProxyConfig,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let dial_res = tokio::select! {
        res = dial_tcp_with_failover(&pool, &target, cfg.connect_timeout, cfg.max_retries) => res,
        () = wait_shutdown(&mut shutdown) => return Ok(()),
    };

    let DialResult {
        entry,
        value: mut upstream_stream,
    } = match dial_res {
        Ok(res) => res,
        Err(err) => {
            tracing::debug!(target = %target, error = %err, "SOCKS5 CONNECT upstream dial failed");
            write_reply(
                &mut client_stream,
                map_failover_error(&err),
                &unspecified_ipv4(),
            )
            .await?;
            return Ok(());
        }
    };

    write_reply(
        &mut client_stream,
        Socks5Reply::Succeeded.as_byte(),
        &unspecified_ipv4(),
    )
    .await?;

    let label = entry.endpoint.endpoint_label();
    if let Err(err) =
        copy_bidirectional_idle(&mut client_stream, &mut upstream_stream, cfg.idle_timeout).await
    {
        tracing::debug!(
            upstream = %label,
            target = %target,
            error = %err,
            "SOCKS5 CONNECT tunnel closed"
        );
    }
    Ok(())
}

async fn handle_udp_associate(
    mut client_tcp: TcpStream,
    peer_addr: SocketAddr,
    assoc_target: TargetAddr,
    pool: ProxyPool,
    cfg: Socks5ProxyConfig,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let dial_res = tokio::select! {
        res = dial_udp_with_failover(&pool, cfg.connect_timeout, cfg.max_retries) => res,
        () = wait_shutdown(&mut shutdown) => return Ok(()),
    };

    let DialResult {
        entry,
        value: assoc,
    } = match dial_res {
        Ok(res) => res,
        Err(err) => {
            tracing::debug!(error = %err, "SOCKS5 UDP ASSOCIATE upstream dial failed");
            write_reply(
                &mut client_tcp,
                map_failover_error(&err),
                &unspecified_ipv4(),
            )
            .await?;
            return Ok(());
        }
    };

    let label = entry.endpoint.endpoint_label();
    let local_tcp_ip = normalize_ip(client_tcp.local_addr()?.ip());
    let peer_tcp_ip = normalize_ip(client_tcp.peer_addr().unwrap_or(peer_addr).ip());

    let client_bind_ip = unspecified_for_family(local_tcp_ip.is_ipv6());
    let client_udp = match bind_udp_socket(client_bind_ip, cfg.udp_port_range).await {
        Ok(sock) => sock,
        Err(err) => {
            tracing::warn!(upstream = %label, error = %err, "failed to bind client UDP relay socket");
            let _ = write_reply(
                &mut client_tcp,
                Socks5Reply::GeneralFailure.as_byte(),
                &unspecified_ipv4(),
            )
            .await;
            return Ok(());
        }
    };

    let upstream_relay_ip = normalize_ip(assoc.relay_addr.ip());
    let upstream_relay_addr = SocketAddr::new(upstream_relay_ip, assoc.relay_addr.port());
    let upstream_bind_ip = unspecified_for_family(upstream_relay_ip.is_ipv6());
    let upstream_udp = match UdpSocket::bind(SocketAddr::new(upstream_bind_ip, 0)).await {
        Ok(sock) => sock,
        Err(err) => {
            tracing::warn!(upstream = %label, error = %err, "failed to bind upstream UDP relay socket");
            let _ = write_reply(
                &mut client_tcp,
                Socks5Reply::GeneralFailure.as_byte(),
                &unspecified_ipv4(),
            )
            .await;
            return Ok(());
        }
    };

    let bnd_port = client_udp.local_addr()?.port();
    let advertise_ip = normalize_ip(cfg.udp_advertise_ip.unwrap_or(local_tcp_ip));
    let bnd_target = ip_port_to_target(advertise_ip, bnd_port);
    write_reply(
        &mut client_tcp,
        Socks5Reply::Succeeded.as_byte(),
        &bnd_target,
    )
    .await?;

    let (expected_client_ip, expected_client_port) =
        extract_udp_client_pin(peer_tcp_ip, &assoc_target);
    run_udp_relay(
        UdpRelaySession {
            client_tcp,
            client_udp,
            upstream_udp,
            assoc,
            upstream_relay_addr,
            expected_client_ip,
            expected_client_port,
            client_is_ipv6: client_bind_ip.is_ipv6(),
            idle_timeout: cfg.idle_timeout,
            label,
        },
        shutdown,
    )
    .await;

    Ok(())
}

struct UdpRelaySession {
    client_tcp: TcpStream,
    client_udp: UdpSocket,
    upstream_udp: UdpSocket,
    assoc: UdpAssociation,
    upstream_relay_addr: SocketAddr,
    expected_client_ip: IpAddr,
    expected_client_port: Option<u16>,
    client_is_ipv6: bool,
    idle_timeout: Option<Duration>,
    label: String,
}

async fn run_udp_relay(mut sess: UdpRelaySession, mut shutdown: watch::Receiver<bool>) {
    let mut client_reply_addr = sess
        .expected_client_port
        .filter(|_| sess.expected_client_ip.is_ipv6() == sess.client_is_ipv6)
        .map(|port| SocketAddr::new(sess.expected_client_ip, port));

    let mut client_buf = vec![0u8; UDP_BUFFER_SIZE];
    let mut upstream_buf = vec![0u8; UDP_BUFFER_SIZE];
    let mut client_tcp_buf = [0u8; 64];
    let mut upstream_tcp_buf = [0u8; 64];

    let idle_sleep = tokio::time::sleep(sess.idle_timeout.unwrap_or(Duration::ZERO));
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            res = sess.client_udp.recv_from(&mut client_buf) => {
                match res {
                    Ok((n, src)) => {
                        if !is_valid_client_packet(
                            &client_buf[..n],
                            src,
                            sess.expected_client_ip,
                            sess.expected_client_port,
                        ) {
                            continue;
                        }
                        if sess.expected_client_port.is_none() {
                            sess.expected_client_port = Some(src.port());
                        }
                        client_reply_addr = Some(src);

                        match sess.upstream_udp.send_to(&client_buf[..n], sess.upstream_relay_addr).await {
                            Ok(_) => {
                                if let Some(t) = sess.idle_timeout {
                                    idle_sleep.as_mut().reset(Instant::now() + t);
                                }
                            }
                            Err(err) => {
                                tracing::debug!(
                                    upstream = %sess.label,
                                    error = %err,
                                    "failed to relay client UDP datagram upstream"
                                );
                            }
                        }
                    }
                    Err(err) if is_transient_udp_err(&err) => continue,
                    Err(err) => {
                        tracing::debug!(upstream = %sess.label, error = %err, "client UDP recv failed");
                        break;
                    }
                }
            }
            res = sess.upstream_udp.recv_from(&mut upstream_buf) => {
                match res {
                    Ok((n, src)) => {
                        if normalize_ip(src.ip()) != sess.upstream_relay_addr.ip()
                            || src.port() != sess.upstream_relay_addr.port()
                            || parse_udp_datagram(&upstream_buf[..n]).is_err()
                        {
                            continue;
                        }
                        if let Some(dst_addr) = client_reply_addr {
                            match sess.client_udp.send_to(&upstream_buf[..n], dst_addr).await {
                                Ok(_) => {
                                    if let Some(t) = sess.idle_timeout {
                                        idle_sleep.as_mut().reset(Instant::now() + t);
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        upstream = %sess.label,
                                        error = %err,
                                        "failed to relay upstream UDP datagram to client"
                                    );
                                }
                            }
                        }
                    }
                    Err(err) if is_transient_udp_err(&err) => continue,
                    Err(err) => {
                        tracing::debug!(upstream = %sess.label, error = %err, "upstream UDP recv failed");
                        break;
                    }
                }
            }
            res = sess.client_tcp.read(&mut client_tcp_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = sess.assoc.control_tcp.read(&mut upstream_tcp_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            () = &mut idle_sleep, if sess.idle_timeout.is_some() => {
                tracing::debug!(upstream = %sess.label, "SOCKS5 UDP session idle timeout");
                break;
            }
            () = wait_shutdown(&mut shutdown) => {
                tracing::debug!(upstream = %sess.label, "SOCKS5 UDP session closed on shutdown");
                break;
            }
        }
    }
}

fn is_valid_client_packet(
    packet: &[u8],
    src: SocketAddr,
    expected_ip: IpAddr,
    expected_port: Option<u16>,
) -> bool {
    if normalize_ip(src.ip()) != expected_ip {
        return false;
    }
    if let Some(pinned_port) = expected_port {
        if src.port() != pinned_port {
            return false;
        }
    }
    parse_udp_datagram(packet).is_ok()
}

fn map_failover_error(err: &FailoverError) -> u8 {
    match err {
        FailoverError::EmptyPool => Socks5Reply::GeneralFailure.as_byte(),
        FailoverError::TargetRefused(rep) => *rep,
        FailoverError::AllAttemptsFailed {
            last_rep: Some(rep),
            ..
        } => *rep,
        FailoverError::AllAttemptsFailed {
            last_rep: None,
            all_timed_out: true,
        } => Socks5Reply::HostUnreachable.as_byte(),
        FailoverError::AllAttemptsFailed {
            last_rep: None,
            all_timed_out: false,
        } => Socks5Reply::GeneralFailure.as_byte(),
        FailoverError::UdpNotSupported => Socks5Reply::CommandNotSupported.as_byte(),
    }
}

fn extract_udp_client_pin(peer_ip: IpAddr, assoc_target: &TargetAddr) -> (IpAddr, Option<u16>) {
    let (dst_ip, dst_port) = match assoc_target {
        TargetAddr::Ipv4(ip, port) => (Some(normalize_ip(IpAddr::V4(*ip))), *port),
        TargetAddr::Ipv6(ip, port) => (Some(normalize_ip(IpAddr::V6(*ip))), *port),
        TargetAddr::Domain(_, port) => (None, *port),
    };

    if let Some(ip) = dst_ip {
        if !ip.is_unspecified() && ip != peer_ip {
            tracing::debug!(
                peer_ip = %peer_ip,
                dst_ip = %ip,
                "UDP ASSOCIATE DST.ADDR differs from TCP peer IP; enforcing TCP peer IP"
            );
        }
    }

    let expected_port = (dst_port != 0).then_some(dst_port);
    (peer_ip, expected_port)
}

async fn bind_udp_socket(bind_ip: IpAddr, range: Option<UdpPortRange>) -> io::Result<UdpSocket> {
    let Some(range) = range else {
        return UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await;
    };

    if range.start == 0 || range.start > range.end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid UDP port range",
        ));
    }

    let count = usize::from(range.end - range.start) + 1;
    let start_offset = UDP_RANGE_CURSOR.fetch_add(1, Ordering::Relaxed) % count;
    let mut last_err = None;

    for step in 0..count {
        let offset = (start_offset + step) % count;
        let port = range.start + offset as u16;
        match UdpSocket::bind(SocketAddr::new(bind_ip, port)).await {
            Ok(sock) => return Ok(sock),
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no free UDP port in configured UDP_PORT_RANGE",
        )
    }))
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn unspecified_for_family(is_ipv6: bool) -> IpAddr {
    if is_ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    }
}

fn ip_port_to_target(ip: IpAddr, port: u16) -> TargetAddr {
    match ip {
        IpAddr::V4(v4) => TargetAddr::Ipv4(v4, port),
        IpAddr::V6(v6) => TargetAddr::Ipv6(v6, port),
    }
}

fn unspecified_ipv4() -> TargetAddr {
    TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0)
}

fn is_transient_udp_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
    )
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

    #[test]
    fn test_normalize_ip_unwraps_ipv4_mapped_ipv6() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(normalize_ip(mapped), IpAddr::V4(Ipv4Addr::LOCALHOST));

        let real_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(normalize_ip(real_v6), real_v6);

        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(normalize_ip(v4), v4);
    }

    #[test]
    fn test_map_failover_error_codes() {
        assert_eq!(map_failover_error(&FailoverError::EmptyPool), 0x01);
        assert_eq!(
            map_failover_error(&FailoverError::TargetRefused(0x05)),
            0x05
        );
        assert_eq!(
            map_failover_error(&FailoverError::TargetRefused(0x02)),
            0x02
        );
        assert_eq!(
            map_failover_error(&FailoverError::AllAttemptsFailed {
                last_rep: Some(0x03),
                all_timed_out: false
            }),
            0x03
        );
        assert_eq!(
            map_failover_error(&FailoverError::AllAttemptsFailed {
                last_rep: None,
                all_timed_out: true
            }),
            0x04
        );
        assert_eq!(
            map_failover_error(&FailoverError::AllAttemptsFailed {
                last_rep: None,
                all_timed_out: false
            }),
            0x01
        );
        assert_eq!(map_failover_error(&FailoverError::UdpNotSupported), 0x07);
    }

    #[test]
    fn test_extract_udp_client_pin_cases() {
        let peer_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(
            extract_udp_client_pin(peer_v4, &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0)),
            (peer_v4, None)
        );
        assert_eq!(
            extract_udp_client_pin(peer_v4, &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 41234)),
            (peer_v4, Some(41234))
        );
        assert_eq!(
            extract_udp_client_pin(peer_v4, &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 41234)),
            (peer_v4, Some(41234))
        );
        assert_eq!(
            extract_udp_client_pin(
                peer_v4,
                &TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 99), 41234)
            ),
            (peer_v4, Some(41234))
        );
    }

    #[tokio::test]
    async fn test_bind_udp_socket_respects_range_and_skips_occupied_port() {
        // Reserve an ephemeral 2-port block by trying a few high bases.
        let mut occupied = None;
        let mut range = UdpPortRange { start: 0, end: 0 };
        for base in [42100u16, 44100, 46100, 48100] {
            if let Ok(sock1) = UdpSocket::bind(("127.0.0.1", base)).await {
                if let Ok(sock2) = UdpSocket::bind(("127.0.0.1", base + 1)).await {
                    drop(sock2);
                    occupied = Some(sock1);
                    range = UdpPortRange {
                        start: base,
                        end: base + 1,
                    };
                    break;
                }
            }
        }
        let occupied = occupied.expect("should find a free 2-port UDP range");

        let bound = bind_udp_socket(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(range))
            .await
            .expect("should fall back to the free port in range");
        assert_eq!(bound.local_addr().unwrap().port(), range.end);

        // When all ports in range are occupied, binding fails cleanly with Err (no panic).
        let err = bind_udp_socket(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(range))
            .await
            .expect_err("exhausted range must return Err");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);

        drop(occupied);
        drop(bound);
    }
}
