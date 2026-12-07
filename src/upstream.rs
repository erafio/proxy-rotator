use crate::io_util::configure_tcp_keepalive;
use crate::parser::ProxyEndpoint;
use crate::pool::{ProxyEntry, ProxyPool};
use crate::socks5_proto::{encode_target_addr, read_target_addr, ProtoError, TargetAddr};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const RFC1929_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// Error classified into 3 tiers (proxy-layer, target refusal, ambiguous connect, or UDP unsupported).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UpstreamError {
    #[error("upstream proxy failure: {reason}")]
    ProxyFailure { reason: String, timed_out: bool },
    #[error("target refused connection with SOCKS5 reply {rep:#04x}")]
    TargetRefused { rep: u8 },
    #[error("ambiguous SOCKS5 connect failure (rep={rep:?}, timed_out={timed_out})")]
    AmbiguousConnect { rep: Option<u8>, timed_out: bool },
    #[error("upstream proxy does not support UDP ASSOCIATE (rep={rep:#04x})")]
    UdpUnsupported { rep: u8 },
}

/// Active upstream SOCKS5 UDP association (TCP control channel + resolved relay socket address).
#[derive(Debug)]
pub struct UdpAssociation {
    pub control_tcp: TcpStream,
    pub relay_addr: SocketAddr,
}

/// Successful failover dial outcome containing the chosen pool entry and established resource.
#[derive(Debug)]
pub struct DialResult<T> {
    pub entry: ProxyEntry,
    pub value: T,
}

/// Terminal error returned by `dial_tcp_with_failover` or `dial_udp_with_failover`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FailoverError {
    #[error("no healthy upstream proxies available")]
    EmptyPool,
    #[error("target refused connection with SOCKS5 reply {0:#04x}")]
    TargetRefused(u8),
    #[error("all upstream attempts failed (last_rep={last_rep:?}, all_timed_out={all_timed_out})")]
    AllAttemptsFailed {
        last_rep: Option<u8>,
        all_timed_out: bool,
    },
    #[error("no healthy upstream proxies support UDP ASSOCIATE")]
    UdpNotSupported,
}

/// Connect to `target` through a single upstream SOCKS5 proxy, preserving `TargetAddr::Domain` for remote DNS.
pub async fn connect_tcp_single(
    endpoint: &ProxyEndpoint,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<TcpStream, UpstreamError> {
    let deadline = Instant::now() + timeout;
    let mut stream = open_and_authenticate(endpoint, deadline).await?;
    let (rep, _bnd) =
        send_socks5_request(&mut stream, endpoint, CMD_CONNECT, target, deadline, true).await?;

    match rep {
        0x00 => Ok(stream),
        0x02 | 0x05 | 0x06 | 0x08 => Err(UpstreamError::TargetRefused { rep }),
        0x01 | 0x03 | 0x04 => Err(UpstreamError::AmbiguousConnect {
            rep: Some(rep),
            timed_out: false,
        }),
        0x07 => Err(UpstreamError::ProxyFailure {
            reason: format!(
                "upstream {} does not support CONNECT (rep=0x07)",
                endpoint.endpoint_label()
            ),
            timed_out: false,
        }),
        other => Err(UpstreamError::AmbiguousConnect {
            rep: Some(other),
            timed_out: false,
        }),
    }
}

/// Establish a `UDP ASSOCIATE` session through a single upstream SOCKS5 proxy.
pub async fn udp_associate_single(
    endpoint: &ProxyEndpoint,
    timeout: Duration,
) -> Result<UdpAssociation, UpstreamError> {
    let deadline = Instant::now() + timeout;
    let mut stream = open_and_authenticate(endpoint, deadline).await?;
    let unspecified = TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0);
    let (rep, bnd) = send_socks5_request(
        &mut stream,
        endpoint,
        CMD_UDP_ASSOCIATE,
        &unspecified,
        deadline,
        false,
    )
    .await?;

    match rep {
        0x00 => {
            let peer_ip = stream
                .peer_addr()
                .map_err(|err| UpstreamError::ProxyFailure {
                    reason: format!(
                        "failed to inspect peer_addr for {}: {err}",
                        endpoint.endpoint_label()
                    ),
                    timed_out: false,
                })?
                .ip();
            let relay_addr = resolve_udp_bnd_addr(peer_ip, endpoint, bnd, deadline).await?;
            Ok(UdpAssociation {
                control_tcp: stream,
                relay_addr,
            })
        }
        0x07 | 0x02 => Err(UpstreamError::UdpUnsupported { rep }),
        other => Err(UpstreamError::ProxyFailure {
            reason: format!(
                "UDP ASSOCIATE failed on {} with SOCKS5 reply {other:#04x}",
                endpoint.endpoint_label()
            ),
            timed_out: false,
        }),
    }
}

/// Dial `target` over healthy pool proxies in round-robin order with 3-tier error failover.
pub async fn dial_tcp_with_failover(
    pool: &ProxyPool,
    target: &TargetAddr,
    connect_timeout: Duration,
    max_retries: usize,
) -> Result<DialResult<TcpStream>, FailoverError> {
    if pool.healthy_count() == 0 {
        return Err(FailoverError::EmptyPool);
    }

    let candidates = pool.next_healthy_candidates(max_retries);
    if candidates.is_empty() {
        return if pool.healthy_count() == 0 {
            Err(FailoverError::EmptyPool)
        } else {
            Err(FailoverError::AllAttemptsFailed {
                last_rep: None,
                all_timed_out: false,
            })
        };
    }

    let mut last_rep: Option<u8> = None;
    let mut all_timed_out = true;
    let mut attempted = 0usize;

    for entry in candidates {
        attempted += 1;
        match connect_tcp_single(&entry.endpoint, target, connect_timeout).await {
            Ok(stream) => {
                return Ok(DialResult {
                    entry,
                    value: stream,
                })
            }
            Err(UpstreamError::ProxyFailure { reason, timed_out }) => {
                tracing::warn!(
                    endpoint = %entry.endpoint.endpoint_label(),
                    reason = %reason,
                    "evicting unhealthy upstream proxy"
                );
                pool.mark_unhealthy(entry.id, reason);
                all_timed_out &= timed_out;
                last_rep = None;
            }
            Err(UpstreamError::TargetRefused { rep }) => {
                return Err(FailoverError::TargetRefused(rep));
            }
            Err(UpstreamError::AmbiguousConnect { rep, timed_out }) => {
                tracing::debug!(
                    endpoint = %entry.endpoint.endpoint_label(),
                    rep = ?rep,
                    timed_out,
                    "ambiguous upstream connect failure; retrying without eviction"
                );
                all_timed_out &= timed_out;
                last_rep = rep;
            }
            Err(UpstreamError::UdpUnsupported { rep }) => {
                all_timed_out = false;
                last_rep = Some(rep);
            }
        }
    }

    Err(FailoverError::AllAttemptsFailed {
        last_rep,
        all_timed_out: attempted > 0 && all_timed_out,
    })
}

/// Establish a `UDP ASSOCIATE` session over healthy UDP-eligible proxies in round-robin order.
pub async fn dial_udp_with_failover(
    pool: &ProxyPool,
    connect_timeout: Duration,
    max_retries: usize,
) -> Result<DialResult<UdpAssociation>, FailoverError> {
    // Check overall pool health first so an empty pool yields SOCKS5 0x01 instead of 0x07.
    if pool.healthy_count() == 0 {
        return Err(FailoverError::EmptyPool);
    }

    let candidates = pool.next_udp_candidates();
    if candidates.is_empty() {
        return if pool.healthy_count() == 0 {
            Err(FailoverError::EmptyPool)
        } else {
            Err(FailoverError::UdpNotSupported)
        };
    }

    let mut error_attempts = 0usize;
    let mut all_timed_out = true;
    let mut last_rep: Option<u8> = None;

    for entry in candidates {
        match udp_associate_single(&entry.endpoint, connect_timeout).await {
            Ok(assoc) => {
                pool.set_udp_supported(entry.id, true);
                return Ok(DialResult {
                    entry,
                    value: assoc,
                });
            }
            Err(UpstreamError::UdpUnsupported { rep }) => {
                tracing::debug!(
                    endpoint = %entry.endpoint.endpoint_label(),
                    rep,
                    "upstream proxy does not support UDP ASSOCIATE; keeping healthy for TCP"
                );
                pool.set_udp_supported(entry.id, false);
            }
            Err(UpstreamError::ProxyFailure { reason, timed_out }) => {
                tracing::warn!(
                    endpoint = %entry.endpoint.endpoint_label(),
                    reason = %reason,
                    "evicting unhealthy upstream proxy during UDP ASSOCIATE"
                );
                pool.mark_unhealthy(entry.id, reason);
                error_attempts += 1;
                all_timed_out &= timed_out;
                last_rep = None;
                if error_attempts >= max_retries {
                    break;
                }
            }
            Err(UpstreamError::TargetRefused { rep }) => {
                return Err(FailoverError::TargetRefused(rep));
            }
            Err(UpstreamError::AmbiguousConnect { rep, timed_out }) => {
                error_attempts += 1;
                all_timed_out &= timed_out;
                last_rep = rep;
                if error_attempts >= max_retries {
                    break;
                }
            }
        }
    }

    if error_attempts == 0 {
        Err(FailoverError::UdpNotSupported)
    } else {
        Err(FailoverError::AllAttemptsFailed {
            last_rep,
            all_timed_out,
        })
    }
}

/// Phase A: open TCP connection, enable keepalive, negotiate SOCKS5 method, and perform RFC 1929 auth.
async fn open_and_authenticate(
    endpoint: &ProxyEndpoint,
    deadline: Instant,
) -> Result<TcpStream, UpstreamError> {
    let label = endpoint.endpoint_label();

    if let Some(auth) = &endpoint.auth {
        if auth.username.len() > 255 || auth.password.len() > 255 {
            return Err(UpstreamError::ProxyFailure {
                reason: format!("RFC 1929 credential length exceeds 255 bytes for {label}"),
                timed_out: false,
            });
        }
    }

    let mut stream = match tokio::time::timeout_at(
        deadline,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            return Err(UpstreamError::ProxyFailure {
                reason: format!("TCP connect to {label} failed: {err}"),
                timed_out: false,
            });
        }
        Err(_) => {
            return Err(UpstreamError::ProxyFailure {
                reason: format!("TCP connect to {label} timed out"),
                timed_out: true,
            });
        }
    };

    configure_tcp_keepalive(&stream);

    let handshake_res = tokio::time::timeout_at(deadline, async {
        let method = if endpoint.auth.is_some() {
            AUTH_USERPASS
        } else {
            AUTH_NONE
        };
        stream.write_all(&[SOCKS_VERSION, 0x01, method]).await?;
        stream.flush().await?;

        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != SOCKS_VERSION || choice[1] != method {
            return Err(PhaseAError::Upstream(UpstreamError::ProxyFailure {
                reason: format!(
                    "SOCKS5 greeting rejected by {label} (ver={:#04x}, method={:#04x})",
                    choice[0], choice[1]
                ),
                timed_out: false,
            }));
        }

        if let Some(auth) = &endpoint.auth {
            let user_bytes = auth.username.as_bytes();
            let pass_bytes = auth.password.as_bytes();
            let mut auth_frame = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
            auth_frame.push(RFC1929_VERSION);
            auth_frame.push(user_bytes.len() as u8);
            auth_frame.extend_from_slice(user_bytes);
            auth_frame.push(pass_bytes.len() as u8);
            auth_frame.extend_from_slice(pass_bytes);

            stream.write_all(&auth_frame).await?;
            stream.flush().await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[0] != RFC1929_VERSION || auth_resp[1] != 0x00 {
                return Err(PhaseAError::Upstream(UpstreamError::ProxyFailure {
                    reason: format!(
                        "RFC 1929 authentication rejected by {label} (status={:#04x})",
                        auth_resp[1]
                    ),
                    timed_out: false,
                }));
            }
        }

        Ok::<(), PhaseAError>(())
    })
    .await;

    match handshake_res {
        Ok(Ok(())) => Ok(stream),
        Ok(Err(PhaseAError::Upstream(err))) => Err(err),
        Ok(Err(PhaseAError::Io(err))) => Err(UpstreamError::ProxyFailure {
            reason: format!("SOCKS5 handshake with {label} failed: {err}"),
            timed_out: false,
        }),
        Err(_) => Err(UpstreamError::ProxyFailure {
            reason: format!("SOCKS5 handshake with {label} timed out"),
            timed_out: true,
        }),
    }
}

enum PhaseAError {
    Upstream(UpstreamError),
    Io(io::Error),
}

impl From<io::Error> for PhaseAError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Phase B: transmit SOCKS5 command request and read reply code + bound address.
async fn send_socks5_request(
    stream: &mut TcpStream,
    endpoint: &ProxyEndpoint,
    cmd: u8,
    target: &TargetAddr,
    deadline: Instant,
    timeout_is_ambiguous: bool,
) -> Result<(u8, TargetAddr), UpstreamError> {
    let label = endpoint.endpoint_label();
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[SOCKS_VERSION, cmd, 0x00]);
    if encode_target_addr(target, &mut req).is_err() {
        return Err(UpstreamError::TargetRefused { rep: 0x08 });
    }

    let res = tokio::time::timeout_at(deadline, async {
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != SOCKS_VERSION {
            return Err(PhaseBError::BadReply(format!(
                "invalid SOCKS5 reply version {:#04x} from {label}",
                hdr[0]
            )));
        }
        let bnd = read_target_addr(stream).await?;
        Ok::<(u8, TargetAddr), PhaseBError>((hdr[1], bnd))
    })
    .await;

    match res {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(PhaseBError::Io(err))) => Err(UpstreamError::ProxyFailure {
            reason: format!("SOCKS5 command exchange with {label} failed: {err}"),
            timed_out: false,
        }),
        Ok(Err(PhaseBError::Proto(err))) => Err(UpstreamError::ProxyFailure {
            reason: format!("malformed SOCKS5 reply from {label}: {err}"),
            timed_out: false,
        }),
        Ok(Err(PhaseBError::BadReply(reason))) => Err(UpstreamError::ProxyFailure {
            reason,
            timed_out: false,
        }),
        Err(_) => {
            if timeout_is_ambiguous {
                Err(UpstreamError::AmbiguousConnect {
                    rep: None,
                    timed_out: true,
                })
            } else {
                Err(UpstreamError::ProxyFailure {
                    reason: format!("SOCKS5 UDP ASSOCIATE timed out on {label}"),
                    timed_out: true,
                })
            }
        }
    }
}

enum PhaseBError {
    Io(io::Error),
    Proto(ProtoError),
    BadReply(String),
}

impl From<io::Error> for PhaseBError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ProtoError> for PhaseBError {
    fn from(err: ProtoError) -> Self {
        match err {
            ProtoError::Io(io_err) => Self::Io(io_err),
            other => Self::Proto(other),
        }
    }
}

fn substitute_unspecified_ip(peer_ip: IpAddr, ip: IpAddr, port: u16) -> SocketAddr {
    if ip.is_unspecified() {
        SocketAddr::new(peer_ip, port)
    } else {
        SocketAddr::new(ip, port)
    }
}

fn ensure_nonzero_udp_port(port: u16, label: &str) -> Result<u16, UpstreamError> {
    if port == 0 {
        return Err(UpstreamError::ProxyFailure {
            reason: format!("upstream {label} returned UDP relay port 0"),
            timed_out: false,
        });
    }
    Ok(port)
}

async fn resolve_udp_bnd_addr(
    peer_ip: IpAddr,
    endpoint: &ProxyEndpoint,
    bnd: TargetAddr,
    deadline: Instant,
) -> Result<SocketAddr, UpstreamError> {
    let label = endpoint.endpoint_label();
    match bnd {
        TargetAddr::Ipv4(ip, port) => {
            let port = ensure_nonzero_udp_port(port, &label)?;
            Ok(substitute_unspecified_ip(peer_ip, IpAddr::V4(ip), port))
        }
        TargetAddr::Ipv6(ip, port) => {
            let port = ensure_nonzero_udp_port(port, &label)?;
            Ok(substitute_unspecified_ip(peer_ip, IpAddr::V6(ip), port))
        }
        TargetAddr::Domain(host, port) => {
            let port = ensure_nonzero_udp_port(port, &label)?;
            let resolved =
                tokio::time::timeout_at(deadline, tokio::net::lookup_host((host.as_str(), port)))
                    .await
                    .map_err(|_| UpstreamError::ProxyFailure {
                        reason: format!("UDP relay BND domain lookup timed out for {label}"),
                        timed_out: true,
                    })?
                    .map_err(|err| UpstreamError::ProxyFailure {
                        reason: format!("UDP relay BND domain lookup failed for {label}: {err}"),
                        timed_out: false,
                    })?
                    .next()
                    .ok_or_else(|| UpstreamError::ProxyFailure {
                        reason: format!(
                            "UDP relay BND domain lookup returned no addresses for {label}"
                        ),
                        timed_out: false,
                    })?;
            Ok(substitute_unspecified_ip(
                peer_ip,
                resolved.ip(),
                resolved.port(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_substitute_unspecified_ip_v4_and_v6() {
        let peer_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let peer_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

        assert_eq!(
            substitute_unspecified_ip(peer_v4, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5000),
            SocketAddr::new(peer_v4, 5000)
        );
        assert_eq!(
            substitute_unspecified_ip(peer_v6, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 5001),
            SocketAddr::new(peer_v6, 5001)
        );
        assert_eq!(
            substitute_unspecified_ip(peer_v4, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5002),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5002)
        );
    }
}
