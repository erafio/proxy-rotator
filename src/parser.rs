use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::Ipv6Addr;
use std::path::Path;
use url::Url;

/// Optional RFC 1929 username/password credentials for an upstream SOCKS5 proxy.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Upstream SOCKS5 proxy endpoint with credential-redacted formatting.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
    pub auth: Option<ProxyAuth>,
}

impl ProxyEndpoint {
    /// Returns `host:port` (or `[ipv6]:port` for IPv6 hosts) without credentials.
    pub fn endpoint_label(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.endpoint_label())
    }
}

impl fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.endpoint_label())
    }
}

/// Result of parsing a proxy list, preserving order and deduplicating endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseResult {
    pub endpoints: Vec<ProxyEndpoint>,
    pub skipped_lines: Vec<usize>,
}

/// Parse proxy list contents from an in-memory string.
pub fn parse_proxy_str(content: &str) -> ParseResult {
    let mut endpoints = Vec::new();
    let mut skipped_lines = Vec::new();
    let mut seen = HashSet::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        match parse_proxy_line(line) {
            Some(ep) => {
                if seen.insert(ep.clone()) {
                    endpoints.push(ep);
                }
            }
            None => {
                // Log only the 1-based line number; never log raw line content or credentials.
                tracing::warn!(line = line_no, "skipping malformed proxy line");
                skipped_lines.push(line_no);
            }
        }
    }

    ParseResult {
        endpoints,
        skipped_lines,
    }
}

/// Read and parse a proxy list file from disk.
pub fn parse_proxy_file(path: &Path) -> io::Result<ParseResult> {
    let content = std::fs::read_to_string(path)?;
    Ok(parse_proxy_str(&content))
}

fn parse_proxy_line(line: &str) -> Option<ProxyEndpoint> {
    if line.contains("://") {
        parse_url_line(line)
    } else {
        parse_plain_line(line)
    }
}

fn parse_url_line(line: &str) -> Option<ProxyEndpoint> {
    let url = Url::parse(line).ok()?;
    if !matches!(url.scheme(), "socks5" | "socks5h") {
        return None;
    }
    if !(url.path().is_empty() || url.path() == "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }

    let raw_host = url.host_str()?;
    if raw_host.is_empty() {
        return None;
    }
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host)
        .to_string();
    let port = url.port().filter(|&p| p != 0)?;

    let auth = if !url.username().is_empty() || url.password().is_some() {
        let username = percent_decode(url.username())?;
        let password = percent_decode(url.password().unwrap_or(""))?;
        Some(ProxyAuth { username, password })
    } else {
        None
    };

    Some(ProxyEndpoint { host, port, auth })
}

fn parse_plain_line(line: &str) -> Option<ProxyEndpoint> {
    if let Some(after_open) = line.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        host.parse::<Ipv6Addr>().ok()?;
        let rest = after_open.get(close + 1..)?.strip_prefix(':')?;
        let parts: Vec<&str> = rest.splitn(3, ':').collect();
        return match parts.as_slice() {
            [port_str] => Some(ProxyEndpoint {
                host: host.to_string(),
                port: parse_port(port_str)?,
                auth: None,
            }),
            [port_str, user, pass] if !user.is_empty() => Some(ProxyEndpoint {
                host: host.to_string(),
                port: parse_port(port_str)?,
                auth: Some(ProxyAuth {
                    username: (*user).to_string(),
                    password: (*pass).to_string(),
                }),
            }),
            _ => None,
        };
    }

    let parts: Vec<&str> = line.splitn(4, ':').collect();
    match parts.as_slice() {
        [host, port_str] if is_valid_plain_host(host) => Some(ProxyEndpoint {
            host: (*host).to_string(),
            port: parse_port(port_str)?,
            auth: None,
        }),
        [host, port_str, user, pass] if is_valid_plain_host(host) && !user.is_empty() => {
            Some(ProxyEndpoint {
                host: (*host).to_string(),
                port: parse_port(port_str)?,
                auth: Some(ProxyAuth {
                    username: (*user).to_string(),
                    password: (*pass).to_string(),
                }),
            })
        }
        _ => None,
    }
}

fn is_valid_plain_host(host: &str) -> bool {
    !host.is_empty()
        && !host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '@' | '[' | ']'))
}

fn parse_port(s: &str) -> Option<u16> {
    s.parse::<u16>().ok().filter(|&p| p != 0)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            let val = (hex_val(hi)? << 4) | hex_val(lo)?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parses_all_four_formats_comments_blanks_and_deduplicates() {
        let input = "\
# Leading comment

socks5://1.1.1.1:1080
socks5h://user:p%40ss@proxy.local:1081
2.2.2.2:1082
   
3.3.3.3:1083:alice:pa:ss
socks5://[::1]:1084
# duplicate of first entry
1.1.1.1:1080
";
        let result = parse_proxy_str(input);
        assert!(result.skipped_lines.is_empty());
        assert_eq!(result.endpoints.len(), 5);

        assert_eq!(
            result.endpoints[0],
            ProxyEndpoint {
                host: "1.1.1.1".to_string(),
                port: 1080,
                auth: None,
            }
        );
        assert_eq!(
            result.endpoints[1],
            ProxyEndpoint {
                host: "proxy.local".to_string(),
                port: 1081,
                auth: Some(ProxyAuth {
                    username: "user".to_string(),
                    password: "p@ss".to_string(),
                }),
            }
        );
        assert_eq!(
            result.endpoints[2],
            ProxyEndpoint {
                host: "2.2.2.2".to_string(),
                port: 1082,
                auth: None,
            }
        );
        assert_eq!(
            result.endpoints[3],
            ProxyEndpoint {
                host: "3.3.3.3".to_string(),
                port: 1083,
                auth: Some(ProxyAuth {
                    username: "alice".to_string(),
                    password: "pa:ss".to_string(),
                }),
            }
        );
        assert_eq!(
            result.endpoints[4],
            ProxyEndpoint {
                host: "::1".to_string(),
                port: 1084,
                auth: None,
            }
        );
        assert_eq!(result.endpoints[4].endpoint_label(), "[::1]:1084");
    }

    #[test]
    fn test_skips_malformed_lines_and_redacts_credentials() {
        let input = "\
not-a-proxy
socks5://secretuser:secretpass@10.0.0.1:1080
http://1.1.1.1:8080
bad:port:user:secret123
";
        let result = parse_proxy_str(input);
        assert_eq!(result.skipped_lines, vec![1, 3, 4]);
        assert_eq!(result.endpoints.len(), 1);

        let ep = &result.endpoints[0];
        let formatted = format!("{ep} {ep:?}");
        assert_eq!(formatted, "10.0.0.1:1080 10.0.0.1:1080");
        assert!(!formatted.contains("secretuser"));
        assert!(!formatted.contains("secretpass"));

        let auth_debug = format!("{:?}", ep.auth.as_ref().unwrap());
        assert!(!auth_debug.contains("secretpass"));
    }

    #[test]
    fn test_parse_proxy_file_reads_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxies.txt");
        std::fs::write(&path, "1.1.1.1:1080\n").unwrap();

        let result = parse_proxy_file(&path).unwrap();
        assert_eq!(result.endpoints.len(), 1);
        assert_eq!(result.endpoints[0].endpoint_label(), "1.1.1.1:1080");
    }
}
