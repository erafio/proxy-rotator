use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const SOCKS_VERSION: u8 = 0x05;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Errors raised while encoding or decoding RFC 1928 SOCKS5 frames.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("unsupported address type: {0:#04x}")]
    UnsupportedAtyp(u8),
    #[error("invalid domain name: {0}")]
    InvalidDomain(String),
    #[error("invalid UDP datagram header: {0}")]
    InvalidUdpHeader(&'static str),
    #[error("truncated packet")]
    Truncated,
}

/// Target address carried in SOCKS5 requests, replies, and UDP headers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr, u16),
    Domain(String, u16),
    Ipv6(Ipv6Addr, u16),
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
            Self::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
        }
    }
}

impl TargetAddr {
    /// Construct a `TargetAddr` from a host string and port without DNS resolution.
    ///
    /// IPv4 and IPv6 literals (including bracketed `[::1]`) are converted to
    /// `TargetAddr::Ipv4` / `TargetAddr::Ipv6`; hostnames are preserved as `TargetAddr::Domain`.
    pub fn from_host_port(host: &str, port: u16) -> Result<Self, ProtoError> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return Err(ProtoError::InvalidDomain("host must not be empty".into()));
        }

        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Ok(v6) = inner.parse::<Ipv6Addr>() {
                return Ok(Self::Ipv6(v6, port));
            }
            if let Ok(v4) = inner.parse::<Ipv4Addr>() {
                return Ok(Self::Ipv4(v4, port));
            }
            return Err(ProtoError::InvalidDomain(format!(
                "invalid bracketed host literal: {trimmed}"
            )));
        }

        if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
            return Ok(Self::Ipv4(v4, port));
        }
        if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
            return Ok(Self::Ipv6(v6, port));
        }

        if trimmed.contains('[')
            || trimmed.contains(']')
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(ProtoError::InvalidDomain(format!(
                "invalid characters in domain: {trimmed}"
            )));
        }
        if trimmed.len() > 255 {
            return Err(ProtoError::InvalidDomain(format!(
                "domain length {} exceeds 255 bytes",
                trimmed.len()
            )));
        }

        Ok(Self::Domain(trimmed.to_string(), port))
    }
}

/// RFC 1928 SOCKS5 command codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Socks5Command {
    Connect = 0x01,
    Bind = 0x02,
    UdpAssociate = 0x03,
}

impl Socks5Command {
    /// Parse a command code byte from the wire.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Connect),
            0x02 => Some(Self::Bind),
            0x03 => Some(Self::UdpAssociate),
            _ => None,
        }
    }

    /// Convert to the RFC 1928 wire byte.
    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

/// RFC 1928 SOCKS5 reply codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Socks5Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    RulesetDenied = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

impl Socks5Reply {
    /// Map a reply code byte to `Socks5Reply` (unknown codes map to `GeneralFailure`).
    pub fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::Succeeded,
            0x01 => Self::GeneralFailure,
            0x02 => Self::RulesetDenied,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TtlExpired,
            0x07 => Self::CommandNotSupported,
            0x08 => Self::AddressTypeNotSupported,
            _ => Self::GeneralFailure,
        }
    }

    /// Convert to the RFC 1928 wire byte.
    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Decoded header of a SOCKS5 UDP request/reply datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub target: TargetAddr,
}

/// Read an RFC 1928 `ATYP + DST.ADDR + DST.PORT` tuple from an async reader.
pub async fn read_target_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr, ProtoError> {
    let atyp = r.read_u8().await?;
    match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            r.read_exact(&mut octets).await?;
            let port = r.read_u16().await?;
            Ok(TargetAddr::Ipv4(Ipv4Addr::from(octets), port))
        }
        ATYP_DOMAIN => {
            let len = r.read_u8().await? as usize;
            if len == 0 {
                return Err(ProtoError::InvalidDomain(
                    "SOCKS5 domain length must not be zero".into(),
                ));
            }
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf).await?;
            let domain = String::from_utf8(buf)
                .map_err(|_| ProtoError::InvalidDomain("domain is not valid UTF-8".into()))?;
            let port = r.read_u16().await?;
            Ok(TargetAddr::Domain(domain, port))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            r.read_exact(&mut octets).await?;
            let port = r.read_u16().await?;
            Ok(TargetAddr::Ipv6(Ipv6Addr::from(octets), port))
        }
        other => Err(ProtoError::UnsupportedAtyp(other)),
    }
}

/// Encode an RFC 1928 `ATYP + ADDR + PORT` tuple onto `out`.
pub fn encode_target_addr(addr: &TargetAddr, out: &mut Vec<u8>) -> Result<(), ProtoError> {
    match addr {
        TargetAddr::Ipv4(ip, port) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ProtoError::InvalidDomain(format!(
                    "domain length {} must be in 1..=255",
                    bytes.len()
                )));
            }
            out.push(ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ipv6(ip, port) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Write an RFC 1928 reply frame (`VER=5, REP, RSV=0, ATYP, BND.ADDR, BND.PORT`).
pub async fn write_reply<W: AsyncWrite + Unpin>(
    w: &mut W,
    rep: u8,
    bind_addr: &TargetAddr,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(24);
    buf.extend_from_slice(&[SOCKS_VERSION, rep, 0x00]);
    encode_target_addr(bind_addr, &mut buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    w.write_all(&buf).await?;
    w.flush().await
}

/// Parse an RFC 1928 UDP datagram header (`RSV=0x0000`, `FRAG=0x00`, `ATYP`, `DST.ADDR`, `DST.PORT`)
/// and return the target address along with the remaining payload slice.
pub fn parse_udp_datagram(buf: &[u8]) -> Result<(TargetAddr, &[u8]), ProtoError> {
    if buf.len() < 4 {
        return Err(ProtoError::Truncated);
    }
    if buf[0] != 0x00 || buf[1] != 0x00 {
        return Err(ProtoError::InvalidUdpHeader("RSV must be 0x0000"));
    }
    if buf[2] != 0x00 {
        return Err(ProtoError::InvalidUdpHeader(
            "FRAG must be 0x00 (fragmentation unsupported)",
        ));
    }

    let atyp = buf[3];
    let rest = &buf[4..];
    match atyp {
        ATYP_IPV4 => {
            if rest.len() < 6 {
                return Err(ProtoError::Truncated);
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((TargetAddr::Ipv4(ip, port), &rest[6..]))
        }
        ATYP_DOMAIN => {
            if rest.is_empty() {
                return Err(ProtoError::Truncated);
            }
            let len = rest[0] as usize;
            if len == 0 {
                return Err(ProtoError::InvalidDomain(
                    "SOCKS5 domain length must not be zero".into(),
                ));
            }
            if rest.len() < 1 + len + 2 {
                return Err(ProtoError::Truncated);
            }
            let domain = std::str::from_utf8(&rest[1..1 + len])
                .map_err(|_| ProtoError::InvalidDomain("domain is not valid UTF-8".into()))?
                .to_string();
            let port = u16::from_be_bytes([rest[1 + len], rest[2 + len]]);
            Ok((TargetAddr::Domain(domain, port), &rest[3 + len..]))
        }
        ATYP_IPV6 => {
            if rest.len() < 18 {
                return Err(ProtoError::Truncated);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((TargetAddr::Ipv6(ip, port), &rest[18..]))
        }
        other => Err(ProtoError::UnsupportedAtyp(other)),
    }
}

/// Encode an RFC 1928 UDP datagram with `RSV=0x0000`, `FRAG=0x00`, `target`, and `payload`.
pub fn encode_udp_datagram(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_target_addr(target, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn test_roundtrip_target_addr_ipv4_domain_ipv6() {
        let v4 = TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 10), 8080);
        let dom = TargetAddr::Domain("api64.ipify.org".to_string(), 443);
        let v6 = TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 9443);

        for addr in [&v4, &dom, &v6] {
            let mut buf = Vec::new();
            encode_target_addr(addr, &mut buf).expect("encode should succeed");
            let mut cursor = Cursor::new(buf);
            let decoded = read_target_addr(&mut cursor)
                .await
                .expect("decode should succeed");
            assert_eq!(&decoded, addr);
        }

        assert_eq!(
            TargetAddr::from_host_port("example.com", 80).unwrap(),
            TargetAddr::Domain("example.com".to_string(), 80)
        );
        assert_eq!(
            TargetAddr::from_host_port("127.0.0.1", 80).unwrap(),
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 80)
        );
        assert_eq!(
            TargetAddr::from_host_port("[::1]", 443).unwrap(),
            TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 443)
        );
        assert_eq!(
            TargetAddr::from_host_port("::1", 443).unwrap(),
            TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 443)
        );
    }

    #[test]
    fn test_udp_datagram_parse_and_reject_invalid_rsv_or_frag() {
        let target = TargetAddr::Domain("dns.google".to_string(), 53);
        let payload = b"\x12\x34hello-udp";
        let packet = encode_udp_datagram(&target, payload).expect("encode should succeed");
        assert_eq!(packet[0..3], [0x00, 0x00, 0x00]);
        assert_eq!(packet[3], 0x03);

        let (parsed_target, parsed_payload) =
            parse_udp_datagram(&packet).expect("valid datagram should parse");
        assert_eq!(parsed_target, target);
        assert_eq!(parsed_payload, payload);

        let mut bad_rsv = packet.clone();
        bad_rsv[0] = 0x01;
        assert!(matches!(
            parse_udp_datagram(&bad_rsv),
            Err(ProtoError::InvalidUdpHeader(_))
        ));

        let mut bad_frag = packet.clone();
        bad_frag[2] = 0x01;
        assert!(matches!(
            parse_udp_datagram(&bad_frag),
            Err(ProtoError::InvalidUdpHeader(_))
        ));

        assert!(matches!(
            parse_udp_datagram(&packet[..6]),
            Err(ProtoError::Truncated)
        ));
    }

    #[tokio::test]
    async fn test_write_reply_and_reply_codes() {
        let mut out = Vec::new();
        let bind = TargetAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1), 1080);
        write_reply(&mut out, Socks5Reply::Succeeded.as_byte(), &bind)
            .await
            .unwrap();
        assert_eq!(out, vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38]);

        assert_eq!(Socks5Reply::from_byte(0x05), Socks5Reply::ConnectionRefused);
        assert_eq!(Socks5Reply::from_byte(0xff), Socks5Reply::GeneralFailure);
        assert_eq!(
            Socks5Command::from_byte(0x03),
            Some(Socks5Command::UdpAssociate)
        );
        assert_eq!(Socks5Command::from_byte(0x99), None);
    }

    #[tokio::test]
    async fn test_domain_bounds_and_ipv4_ipv6_udp_datagrams() {
        let too_long = "a".repeat(256);
        assert!(matches!(
            TargetAddr::from_host_port(&too_long, 80),
            Err(ProtoError::InvalidDomain(_))
        ));
        assert!(matches!(
            encode_target_addr(&TargetAddr::Domain(too_long, 80), &mut Vec::new()),
            Err(ProtoError::InvalidDomain(_))
        ));
        assert!(matches!(
            encode_target_addr(&TargetAddr::Domain(String::new(), 80), &mut Vec::new()),
            Err(ProtoError::InvalidDomain(_))
        ));

        let mut bad_atyp = Cursor::new(vec![0x09]);
        assert!(matches!(
            read_target_addr(&mut bad_atyp).await,
            Err(ProtoError::UnsupportedAtyp(0x09))
        ));

        for target in [
            TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8), 53),
            TargetAddr::Ipv6(
                Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
                53,
            ),
        ] {
            let pkt = encode_udp_datagram(&target, b"abc").unwrap();
            let (got_target, got_payload) = parse_udp_datagram(&pkt).unwrap();
            assert_eq!(got_target, target);
            assert_eq!(got_payload, b"abc");
        }
    }
}
