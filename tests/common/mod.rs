#![allow(dead_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use proxy_rotator::parser::{ProxyAuth, ProxyEndpoint};
use proxy_rotator::socks5_proto::{
    encode_udp_datagram, parse_udp_datagram, read_target_addr, write_reply, TargetAddr,
};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

/// Configuration for the reusable local mock SOCKS5 upstream server.
#[derive(Debug, Clone)]
pub struct MockSocks5Config {
    pub required_auth: Option<(String, String)>,
    pub forced_connect_rep: Option<u8>,
    pub forced_udp_rep: Option<u8>,
    pub allow_udp: bool,
    pub return_unspecified_udp_bnd: bool,
    pub connect_delay: Duration,
    pub handshake_delay: Duration,
    pub domain_overrides: HashMap<String, IpAddr>,
    pub target_overrides: HashMap<(String, u16), SocketAddr>,
}

impl Default for MockSocks5Config {
    fn default() -> Self {
        Self {
            required_auth: None,
            forced_connect_rep: None,
            forced_udp_rep: None,
            allow_udp: false,
            return_unspecified_udp_bnd: false,
            connect_delay: Duration::ZERO,
            handshake_delay: Duration::ZERO,
            domain_overrides: HashMap::new(),
            target_overrides: HashMap::new(),
        }
    }
}

/// Local mock SOCKS5 upstream supporting RFC 1929 auth, TCP CONNECT, UDP ASSOCIATE,
/// forced reply errors, delays, and target/count recording.
pub struct MockSocks5Server {
    pub addr: SocketAddr,
    pub recorded_targets: Arc<Mutex<Vec<TargetAddr>>>,
    pub recorded_udp_targets: Arc<Mutex<Vec<TargetAddr>>>,
    pub connect_count: Arc<AtomicUsize>,
    pub udp_associate_count: Arc<AtomicUsize>,
    pub active_udp_sessions: Arc<AtomicUsize>,
    pub closed_udp_sessions: Arc<AtomicUsize>,
    required_auth: Option<(String, String)>,
    shutdown_tx: watch::Sender<bool>,
}

impl MockSocks5Server {
    /// Spawn a new mock SOCKS5 server bound to `127.0.0.1:0`.
    pub async fn spawn(config: MockSocks5Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock SOCKS5 bind should succeed");
        let addr = listener.local_addr().expect("local_addr should succeed");

        let recorded_targets = Arc::new(Mutex::new(Vec::new()));
        let recorded_udp_targets = Arc::new(Mutex::new(Vec::new()));
        let connect_count = Arc::new(AtomicUsize::new(0));
        let udp_associate_count = Arc::new(AtomicUsize::new(0));
        let active_udp_sessions = Arc::new(AtomicUsize::new(0));
        let closed_udp_sessions = Arc::new(AtomicUsize::new(0));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let required_auth = config.required_auth.clone();

        let state = MockSocks5State {
            config: Arc::new(config),
            recorded_targets: Arc::clone(&recorded_targets),
            recorded_udp_targets: Arc::clone(&recorded_udp_targets),
            connect_count: Arc::clone(&connect_count),
            udp_associate_count: Arc::clone(&udp_associate_count),
            active_udp_sessions: Arc::clone(&active_udp_sessions),
            closed_udp_sessions: Arc::clone(&closed_udp_sessions),
        };

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let conn_state = state.clone();
                                let mut conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    let _ = handle_socks5_client(stream, conn_state, &mut conn_shutdown).await;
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

        Self {
            addr,
            recorded_targets,
            recorded_udp_targets,
            connect_count,
            udp_associate_count,
            active_udp_sessions,
            closed_udp_sessions,
            required_auth,
            shutdown_tx,
        }
    }

    /// Build a `ProxyEndpoint` matching this server's configured auth.
    pub fn endpoint(&self) -> ProxyEndpoint {
        let auth = self
            .required_auth
            .as_ref()
            .map(|(username, password)| ProxyAuth {
                username: username.clone(),
                password: password.clone(),
            });
        self.endpoint_with_auth(auth)
    }

    /// Build a `ProxyEndpoint` pointing to this server with custom auth.
    pub fn endpoint_with_auth(&self, auth: Option<ProxyAuth>) -> ProxyEndpoint {
        ProxyEndpoint {
            host: self.addr.ip().to_string(),
            port: self.addr.port(),
            auth,
        }
    }

    /// Format this mock server as a `proxies.txt` line.
    pub fn proxy_line(&self) -> String {
        match &self.required_auth {
            Some((u, p)) => format!("socks5://{u}:{p}@{}", self.addr),
            None => format!("socks5://{}", self.addr),
        }
    }

    /// Number of TCP CONNECT requests received.
    pub fn connect_count(&self) -> usize {
        self.connect_count.load(Ordering::SeqCst)
    }

    /// Number of UDP ASSOCIATE requests received.
    pub fn udp_associate_count(&self) -> usize {
        self.udp_associate_count.load(Ordering::SeqCst)
    }

    /// Currently active UDP relay sessions.
    pub fn active_udp_sessions(&self) -> usize {
        self.active_udp_sessions.load(Ordering::SeqCst)
    }

    /// Number of UDP relay sessions closed after TCP control EOF or shutdown.
    pub fn closed_udp_sessions(&self) -> usize {
        self.closed_udp_sessions.load(Ordering::SeqCst)
    }

    /// Snapshot of recorded TCP CONNECT target addresses.
    pub fn recorded_targets(&self) -> Vec<TargetAddr> {
        self.recorded_targets.lock().unwrap().clone()
    }

    /// Snapshot of recorded UDP datagram target addresses.
    pub fn recorded_udp_targets(&self) -> Vec<TargetAddr> {
        self.recorded_udp_targets.lock().unwrap().clone()
    }

    /// Trigger graceful shutdown of this mock server.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for MockSocks5Server {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[derive(Clone)]
struct MockSocks5State {
    config: Arc<MockSocks5Config>,
    recorded_targets: Arc<Mutex<Vec<TargetAddr>>>,
    recorded_udp_targets: Arc<Mutex<Vec<TargetAddr>>>,
    connect_count: Arc<AtomicUsize>,
    udp_associate_count: Arc<AtomicUsize>,
    active_udp_sessions: Arc<AtomicUsize>,
    closed_udp_sessions: Arc<AtomicUsize>,
}

async fn sleep_or_shutdown(duration: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if duration.is_zero() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(duration) => true,
        _ = shutdown.changed() => false,
    }
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    state: MockSocks5State,
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    if !sleep_or_shutdown(state.config.handshake_delay, shutdown).await {
        return Ok(());
    }

    let ver = stream.read_u8().await?;
    if ver != 0x05 {
        return Ok(());
    }
    let nmethods = stream.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if let Some((expected_user, expected_pass)) = &state.config.required_auth {
        if !methods.contains(&0x02) {
            stream.write_all(&[0x05, 0xFF]).await?;
            stream.flush().await?;
            return Ok(());
        }
        stream.write_all(&[0x05, 0x02]).await?;
        stream.flush().await?;

        let auth_ver = stream.read_u8().await?;
        let ulen = stream.read_u8().await? as usize;
        let mut user = vec![0u8; ulen];
        stream.read_exact(&mut user).await?;
        let plen = stream.read_u8().await? as usize;
        let mut pass = vec![0u8; plen];
        stream.read_exact(&mut pass).await?;

        let valid = auth_ver == 0x01
            && user == expected_user.as_bytes()
            && pass == expected_pass.as_bytes();
        if !valid {
            stream.write_all(&[0x01, 0x01]).await?;
            stream.flush().await?;
            return Ok(());
        }
        stream.write_all(&[0x01, 0x00]).await?;
        stream.flush().await?;
    } else {
        if !methods.contains(&0x00) {
            stream.write_all(&[0x05, 0xFF]).await?;
            stream.flush().await?;
            return Ok(());
        }
        stream.write_all(&[0x05, 0x00]).await?;
        stream.flush().await?;
    }

    let mut req_hdr = [0u8; 3];
    stream.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 {
        return Ok(());
    }
    let cmd = req_hdr[1];
    let target = read_target_addr(&mut stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    match cmd {
        0x01 => handle_mock_connect(stream, target, state, shutdown).await,
        0x03 => handle_mock_udp_associate(stream, state, shutdown).await,
        _ => {
            write_reply(
                &mut stream,
                0x07,
                &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
            )
            .await
        }
    }
}

async fn handle_mock_connect(
    mut stream: TcpStream,
    target: TargetAddr,
    state: MockSocks5State,
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    state.connect_count.fetch_add(1, Ordering::SeqCst);
    state.recorded_targets.lock().unwrap().push(target.clone());

    if !sleep_or_shutdown(state.config.connect_delay, shutdown).await {
        return Ok(());
    }

    if let Some(rep) = state.config.forced_connect_rep {
        write_reply(
            &mut stream,
            rep,
            &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        )
        .await?;
        return Ok(());
    }

    match connect_target(&target, &state.config).await {
        Ok(mut target_stream) => {
            let bnd = target_stream
                .local_addr()
                .map(socket_addr_to_target)
                .unwrap_or(TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0));
            write_reply(&mut stream, 0x00, &bnd).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target_stream).await;
        }
        Err(err) => {
            let rep = match err.kind() {
                io::ErrorKind::ConnectionRefused => 0x05,
                _ => 0x04,
            };
            write_reply(
                &mut stream,
                rep,
                &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
            )
            .await?;
        }
    }

    Ok(())
}

async fn handle_mock_udp_associate(
    mut stream: TcpStream,
    state: MockSocks5State,
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    state.udp_associate_count.fetch_add(1, Ordering::SeqCst);

    if !sleep_or_shutdown(state.config.connect_delay, shutdown).await {
        return Ok(());
    }

    if let Some(rep) = state.config.forced_udp_rep {
        write_reply(
            &mut stream,
            rep,
            &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        )
        .await?;
        return Ok(());
    }

    if !state.config.allow_udp {
        write_reply(
            &mut stream,
            0x07,
            &TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        )
        .await?;
        return Ok(());
    }

    let client_relay_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let target_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let relay_port = client_relay_sock.local_addr()?.port();

    let bnd = if state.config.return_unspecified_udp_bnd {
        TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, relay_port)
    } else {
        TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, relay_port)
    };
    write_reply(&mut stream, 0x00, &bnd).await?;

    state.active_udp_sessions.fetch_add(1, Ordering::SeqCst);

    let mut client_buf = vec![0u8; 65535];
    let mut target_buf = vec![0u8; 65535];
    let mut tcp_buf = [0u8; 64];
    let mut last_client_peer: Option<SocketAddr> = None;

    loop {
        tokio::select! {
            res = client_relay_sock.recv_from(&mut client_buf) => {
                if let Ok((n, peer)) = res {
                    last_client_peer = Some(peer);
                    if let Ok((dst, payload)) = parse_udp_datagram(&client_buf[..n]) {
                        state.recorded_udp_targets.lock().unwrap().push(dst.clone());
                        if let Ok(resolved) = resolve_target_addr(&dst, &state.config).await {
                            let _ = target_sock.send_to(payload, resolved).await;
                        }
                    }
                }
            }
            res = target_sock.recv_from(&mut target_buf) => {
                if let Ok((n, src)) = res {
                    if let Some(peer) = last_client_peer {
                        if let Ok(pkt) = encode_udp_datagram(&socket_addr_to_target(src), &target_buf[..n]) {
                            let _ = client_relay_sock.send_to(&pkt, peer).await;
                        }
                    }
                }
            }
            res = stream.read(&mut tcp_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    state.active_udp_sessions.fetch_sub(1, Ordering::SeqCst);
    state.closed_udp_sessions.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

async fn connect_target(target: &TargetAddr, config: &MockSocks5Config) -> io::Result<TcpStream> {
    match target {
        TargetAddr::Ipv4(ip, port) => TcpStream::connect((*ip, *port)).await,
        TargetAddr::Ipv6(ip, port) => TcpStream::connect((*ip, *port)).await,
        TargetAddr::Domain(host, port) => {
            if let Some(&override_addr) = config.target_overrides.get(&(host.clone(), *port)) {
                return TcpStream::connect(override_addr).await;
            }
            if let Some(&override_ip) = config.domain_overrides.get(host) {
                return TcpStream::connect(SocketAddr::new(override_ip, *port)).await;
            }
            TcpStream::connect((host.as_str(), *port)).await
        }
    }
}

async fn resolve_target_addr(
    target: &TargetAddr,
    config: &MockSocks5Config,
) -> io::Result<SocketAddr> {
    match target {
        TargetAddr::Ipv4(ip, port) => Ok(SocketAddr::new(IpAddr::V4(*ip), *port)),
        TargetAddr::Ipv6(ip, port) => Ok(SocketAddr::new(IpAddr::V6(*ip), *port)),
        TargetAddr::Domain(host, port) => {
            if let Some(&override_addr) = config.target_overrides.get(&(host.clone(), *port)) {
                return Ok(override_addr);
            }
            if let Some(&override_ip) = config.domain_overrides.get(host) {
                return Ok(SocketAddr::new(override_ip, *port));
            }
            let mut addrs = tokio::net::lookup_host((host.as_str(), *port)).await?;
            addrs
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addr"))
        }
    }
}

fn socket_addr_to_target(addr: SocketAddr) -> TargetAddr {
    match addr {
        SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
        SocketAddr::V6(v6) => TargetAddr::Ipv6(*v6.ip(), v6.port()),
    }
}

/// Recorded inbound HTTP request captured by `MockHttpServer`.
#[derive(Debug, Clone)]
pub struct RecordedHttpRequest {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Configuration for `MockHttpServer`.
#[derive(Debug, Clone, Default)]
pub struct MockHttpConfig {
    pub fixed_ip_json: Option<String>,
}

/// Local HTTP/1.1 mock server for proxy forwarding and health-check tests.
pub struct MockHttpServer {
    pub addr: SocketAddr,
    pub recorded_requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl MockHttpServer {
    /// Snapshot of recorded HTTP requests.
    pub fn recorded_requests(&self) -> Vec<RecordedHttpRequest> {
        self.recorded_requests.lock().unwrap().clone()
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Spawn a local HTTP/1.1 mock server bound to `127.0.0.1:0`.
pub async fn spawn_mock_http_server(config: MockHttpConfig) -> MockHttpServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock HTTP bind should succeed");
    let addr = listener.local_addr().expect("local_addr should succeed");
    let recorded_requests = Arc::new(Mutex::new(Vec::new()));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let reqs = Arc::clone(&recorded_requests);
    let fixed_ip_json = config.fixed_ip_json;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let reqs = Arc::clone(&reqs);
                            let fixed_ip = fixed_ip_json.clone();
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let reqs = Arc::clone(&reqs);
                                    let fixed_ip = fixed_ip.clone();
                                    async move {
                                        let method = req.method().to_string();
                                        let uri = req.uri().to_string();
                                        let headers: Vec<(String, String)> = req
                                            .headers()
                                            .iter()
                                            .map(|(k, v)| {
                                                (
                                                    k.as_str().to_string(),
                                                    v.to_str().unwrap_or("").to_string(),
                                                )
                                            })
                                            .collect();
                                        let body = req
                                            .into_body()
                                            .collect()
                                            .await
                                            .map(|c| c.to_bytes().to_vec())
                                            .unwrap_or_default();

                                        reqs.lock().unwrap().push(RecordedHttpRequest {
                                            method: method.clone(),
                                            uri: uri.clone(),
                                            headers: headers.clone(),
                                            body: body.clone(),
                                        });

                                        let json_body = if let Some(ip) = fixed_ip {
                                            serde_json::json!({ "ip": ip }).to_string()
                                        } else {
                                            serde_json::json!({
                                                "method": method,
                                                "uri": uri,
                                                "headers": headers,
                                                "body": String::from_utf8_lossy(&body),
                                            })
                                            .to_string()
                                        };

                                        Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header("content-type", "application/json")
                                                .body(Full::new(Bytes::from(json_body)))
                                                .unwrap(),
                                        )
                                    }
                                });
                                let _ = http1::Builder::new()
                                    .preserve_header_case(true)
                                    .title_case_headers(true)
                                    .serve_connection(io, svc)
                                    .await;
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

    MockHttpServer {
        addr,
        recorded_requests,
        shutdown_tx,
    }
}

/// Local UDP echo target server for testing SOCKS5 UDP ASSOCIATE end-to-end.
pub struct MockUdpEchoServer {
    pub addr: SocketAddr,
    pub packet_count: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
}

impl MockUdpEchoServer {
    pub fn packet_count(&self) -> usize {
        self.packet_count.load(Ordering::SeqCst)
    }
}

impl Drop for MockUdpEchoServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Spawn a local UDP echo server bound to `127.0.0.1:0`.
pub async fn spawn_mock_udp_echo_server() -> MockUdpEchoServer {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("mock UDP echo bind should succeed");
    let addr = sock.local_addr().expect("local_addr should succeed");
    let packet_count = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&packet_count);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                res = sock.recv_from(&mut buf) => {
                    match res {
                        Ok((n, peer)) => {
                            count.fetch_add(1, Ordering::SeqCst);
                            let _ = sock.send_to(&buf[..n], peer).await;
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

    MockUdpEchoServer {
        addr,
        packet_count,
        shutdown_tx,
    }
}

/// Local TCP echo target server for testing SOCKS5 TCP CONNECT tunnels.
pub struct MockTcpEchoServer {
    pub addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for MockTcpEchoServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Spawn a local TCP echo server bound to `127.0.0.1:0`.
pub async fn spawn_mock_tcp_echo_server() -> MockTcpEchoServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock TCP echo bind should succeed");
    let addr = listener.local_addr().expect("local_addr should succeed");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((mut stream, _)) => {
                            tokio::spawn(async move {
                                let (mut rd, mut wr) = stream.split();
                                let _ = tokio::io::copy(&mut rd, &mut wr).await;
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

    MockTcpEchoServer { addr, shutdown_tx }
}
