use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;
use thiserror::Error;
use url::Url;

/// Inclusive non-zero UDP port range for `UDP ASSOCIATE` relay sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPortRange {
    pub start: u16,
    pub end: u16,
}

/// Errors produced when parsing or validating environment configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid value for {var}: {reason}")]
    InvalidValue { var: &'static str, reason: String },
}

/// Runtime configuration loaded from environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub http_bind: SocketAddr,
    pub socks5_bind: SocketAddr,
    pub admin_bind: Option<SocketAddr>,
    pub udp_advertise_ip: Option<IpAddr>,
    pub udp_port_range: Option<UdpPortRange>,
    pub proxy_file: PathBuf,
    pub health_check_url: Url,
    pub health_check_interval: Duration,
    pub health_check_timeout: Duration,
    pub health_check_concurrency: usize,
    pub connect_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_retries: usize,
    pub reload_poll_interval: Duration,
    pub rust_log: String,
}

impl Config {
    /// Load configuration from the current process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        let vars: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&vars)
    }

    /// Load and validate configuration from an explicit key-value map.
    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let http_bind = parse_parsed(vars, "HTTP_BIND", "0.0.0.0:8080")?;
        let socks5_bind = parse_parsed(vars, "SOCKS5_BIND", "0.0.0.0:1080")?;
        let admin_bind = parse_optional_socket_addr(vars, "ADMIN_BIND", "0.0.0.0:9090")?;
        let udp_advertise_ip = parse_optional(vars, "UDP_ADVERTISE_IP")?;
        let udp_port_range = match non_empty_trimmed(vars, "UDP_PORT_RANGE") {
            None => None,
            Some(raw) => Some(parse_udp_port_range(raw)?),
        };
        let proxy_file = match vars.get("PROXY_FILE") {
            None => PathBuf::from("/config/proxies.txt"),
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(invalid("PROXY_FILE", "must not be empty"));
                }
                PathBuf::from(trimmed)
            }
        };
        let health_check_url = parse_health_check_url(
            vars.get("HEALTH_CHECK_URL")
                .map(|s| s.trim())
                .unwrap_or("https://api64.ipify.org?format=json"),
        )?;
        let health_check_interval =
            Duration::from_secs(parse_positive_u64(vars, "HEALTH_CHECK_INTERVAL_SECS", 30)?);
        let health_check_timeout =
            Duration::from_secs(parse_positive_u64(vars, "HEALTH_CHECK_TIMEOUT_SECS", 10)?);
        let health_check_concurrency = parse_positive_usize(vars, "HEALTH_CHECK_CONCURRENCY", 16)?;
        let connect_timeout =
            Duration::from_secs(parse_positive_u64(vars, "CONNECT_TIMEOUT_SECS", 10)?);
        let idle_timeout = parse_idle_timeout(vars)?;
        let max_retries = parse_positive_usize(vars, "MAX_RETRIES", 3)?;
        let reload_poll_interval =
            Duration::from_secs(parse_positive_u64(vars, "RELOAD_POLL_INTERVAL_SECS", 5)?);
        let rust_log = non_empty_trimmed(vars, "RUST_LOG")
            .unwrap_or("info")
            .to_string();

        Ok(Self {
            http_bind,
            socks5_bind,
            admin_bind,
            udp_advertise_ip,
            udp_port_range,
            proxy_file,
            health_check_url,
            health_check_interval,
            health_check_timeout,
            health_check_concurrency,
            connect_timeout,
            idle_timeout,
            max_retries,
            reload_poll_interval,
            rust_log,
        })
    }
}

fn invalid(var: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        var,
        reason: reason.into(),
    }
}

fn non_empty_trimmed<'a>(vars: &'a HashMap<String, String>, var: &str) -> Option<&'a str> {
    vars.get(var).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn parse_parsed<T>(
    vars: &HashMap<String, String>,
    var: &'static str,
    default: &str,
) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    let raw = vars.get(var).map(|s| s.trim()).unwrap_or(default);
    raw.parse::<T>().map_err(|e| invalid(var, e.to_string()))
}

fn parse_optional<T>(
    vars: &HashMap<String, String>,
    var: &'static str,
) -> Result<Option<T>, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    match non_empty_trimmed(vars, var) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<T>()
            .map(Some)
            .map_err(|e| invalid(var, e.to_string())),
    }
}

fn parse_optional_socket_addr(
    vars: &HashMap<String, String>,
    var: &'static str,
    default: &str,
) -> Result<Option<SocketAddr>, ConfigError> {
    match vars.get(var) {
        None => default
            .parse::<SocketAddr>()
            .map(Some)
            .map_err(|e| invalid(var, e.to_string())),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<SocketAddr>()
                    .map(Some)
                    .map_err(|e| invalid(var, e.to_string()))
            }
        }
    }
}

fn parse_positive_u64(
    vars: &HashMap<String, String>,
    var: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    match vars.get(var) {
        None => Ok(default),
        Some(raw) => {
            let v: u64 = raw
                .trim()
                .parse()
                .map_err(|e: std::num::ParseIntError| invalid(var, e.to_string()))?;
            if v == 0 {
                return Err(invalid(var, "must be greater than 0"));
            }
            Ok(v)
        }
    }
}

fn parse_positive_usize(
    vars: &HashMap<String, String>,
    var: &'static str,
    default: usize,
) -> Result<usize, ConfigError> {
    match vars.get(var) {
        None => Ok(default),
        Some(raw) => {
            let v: usize = raw
                .trim()
                .parse()
                .map_err(|e: std::num::ParseIntError| invalid(var, e.to_string()))?;
            if v == 0 {
                return Err(invalid(var, "must be greater than 0"));
            }
            Ok(v)
        }
    }
}

fn parse_idle_timeout(vars: &HashMap<String, String>) -> Result<Option<Duration>, ConfigError> {
    match vars.get("IDLE_TIMEOUT_SECS") {
        None => Ok(Some(Duration::from_secs(300))),
        Some(raw) => {
            let secs: u64 = raw
                .trim()
                .parse()
                .map_err(|e: std::num::ParseIntError| invalid("IDLE_TIMEOUT_SECS", e.to_string()))?;
            if secs == 0 {
                Ok(None)
            } else {
                Ok(Some(Duration::from_secs(secs)))
            }
        }
    }
}

fn parse_udp_port_range(raw: &str) -> Result<UdpPortRange, ConfigError> {
    let (start_str, end_str) = raw
        .split_once('-')
        .ok_or_else(|| invalid("UDP_PORT_RANGE", "expected <start>-<end>"))?;
    let start: u16 = start_str
        .trim()
        .parse()
        .map_err(|e: std::num::ParseIntError| invalid("UDP_PORT_RANGE", e.to_string()))?;
    let end: u16 = end_str
        .trim()
        .parse()
        .map_err(|e: std::num::ParseIntError| invalid("UDP_PORT_RANGE", e.to_string()))?;
    if start == 0 || start > end {
        return Err(invalid(
            "UDP_PORT_RANGE",
            "range must satisfy 1 <= start <= end",
        ));
    }
    Ok(UdpPortRange { start, end })
}

fn parse_health_check_url(raw: &str) -> Result<Url, ConfigError> {
    let url = Url::parse(raw).map_err(|e| invalid("HEALTH_CHECK_URL", e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid(
            "HEALTH_CHECK_URL",
            "scheme must be http or https",
        ));
    }
    if url.host_str().is_none() {
        return Err(invalid("HEALTH_CHECK_URL", "URL must include a host"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn test_defaults_match_spec() {
        let cfg = Config::from_map(&HashMap::new()).expect("default config should parse");

        assert_eq!(
            cfg.http_bind,
            "0.0.0.0:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            cfg.socks5_bind,
            "0.0.0.0:1080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            cfg.admin_bind,
            Some("0.0.0.0:9090".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(cfg.udp_advertise_ip, None);
        assert_eq!(cfg.udp_port_range, None);
        assert_eq!(cfg.proxy_file, PathBuf::from("/config/proxies.txt"));
        assert_eq!(
            cfg.health_check_url.as_str(),
            "https://api64.ipify.org/?format=json"
        );
        assert_eq!(cfg.health_check_interval, Duration::from_secs(30));
        assert_eq!(cfg.health_check_timeout, Duration::from_secs(10));
        assert_eq!(cfg.health_check_concurrency, 16);
        assert_eq!(cfg.connect_timeout, Duration::from_secs(10));
        assert_eq!(cfg.idle_timeout, Some(Duration::from_secs(300)));
        assert_eq!(cfg.max_retries, 3);
        assert_eq!(cfg.reload_poll_interval, Duration::from_secs(5));
        assert_eq!(cfg.rust_log, "info");
    }

    #[test]
    fn test_disable_admin_and_idle_timeout_and_parse_udp_range() {
        let mut vars = HashMap::new();
        vars.insert("ADMIN_BIND".to_string(), "".to_string());
        vars.insert("IDLE_TIMEOUT_SECS".to_string(), "0".to_string());
        vars.insert("UDP_PORT_RANGE".to_string(), "30000-30100".to_string());
        vars.insert("UDP_ADVERTISE_IP".to_string(), "127.0.0.1".to_string());
        vars.insert("RUST_LOG".to_string(), "debug".to_string());

        let cfg = Config::from_map(&vars).expect("valid overrides should parse");

        assert_eq!(cfg.admin_bind, None);
        assert_eq!(cfg.idle_timeout, None);
        assert_eq!(
            cfg.udp_port_range,
            Some(UdpPortRange {
                start: 30000,
                end: 30100
            })
        );
        assert_eq!(
            cfg.udp_advertise_ip,
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(cfg.rust_log, "debug");
    }

    #[test]
    fn test_rejects_invalid_udp_range_and_zero_concurrency() {
        let mut bad_range = HashMap::new();
        bad_range.insert("UDP_PORT_RANGE".to_string(), "30100-30000".to_string());
        assert!(Config::from_map(&bad_range).is_err());

        let mut zero_start = HashMap::new();
        zero_start.insert("UDP_PORT_RANGE".to_string(), "0-100".to_string());
        assert!(Config::from_map(&zero_start).is_err());

        let mut zero_concurrency = HashMap::new();
        zero_concurrency.insert("HEALTH_CHECK_CONCURRENCY".to_string(), "0".to_string());
        assert!(Config::from_map(&zero_concurrency).is_err());

        let mut zero_interval = HashMap::new();
        zero_interval.insert("HEALTH_CHECK_INTERVAL_SECS".to_string(), "0".to_string());
        assert!(Config::from_map(&zero_interval).is_err());

        let mut zero_hc_timeout = HashMap::new();
        zero_hc_timeout.insert("HEALTH_CHECK_TIMEOUT_SECS".to_string(), "0".to_string());
        assert!(Config::from_map(&zero_hc_timeout).is_err());

        let mut zero_conn_timeout = HashMap::new();
        zero_conn_timeout.insert("CONNECT_TIMEOUT_SECS".to_string(), "0".to_string());
        assert!(Config::from_map(&zero_conn_timeout).is_err());

        let mut zero_retries = HashMap::new();
        zero_retries.insert("MAX_RETRIES".to_string(), "0".to_string());
        assert!(Config::from_map(&zero_retries).is_err());

        let mut zero_reload = HashMap::new();
        zero_reload.insert("RELOAD_POLL_INTERVAL_SECS".to_string(), "0".to_string());
        assert!(Config::from_map(&zero_reload).is_err());

        let mut bad_scheme = HashMap::new();
        bad_scheme.insert(
            "HEALTH_CHECK_URL".to_string(),
            "ftp://example.com/health".to_string(),
        );
        assert!(Config::from_map(&bad_scheme).is_err());
    }
}
