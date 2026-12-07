use crate::parser::{parse_proxy_str, ProxyEndpoint};
use crate::pool::{HealthUpdate, ProxyEntry, ProxyPool};
use crate::socks5_proto::TargetAddr;
use crate::upstream::connect_tcp_single;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use url::Url;

const MAX_HEALTH_BODY_BYTES: usize = 64 * 1024;

/// Active health-checker probing upstream SOCKS5 proxies via HTTP/HTTPS requests.
#[derive(Debug, Clone)]
pub struct HealthChecker {
    url: Url,
    timeout: Duration,
    concurrency: usize,
    tls_config: Arc<rustls::ClientConfig>,
}

impl HealthChecker {
    /// Construct a `HealthChecker` trusting Mozilla roots via `webpki_roots` (pure-Rust `rustls` + `ring`).
    pub fn new(url: Url, timeout: Duration, concurrency: usize) -> Self {
        let root_store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring crypto provider supports default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Self::with_tls_config(url, timeout, concurrency, Arc::new(tls_config))
    }

    /// Construct a `HealthChecker` with a custom `rustls::ClientConfig` (useful for tests with a local CA).
    pub fn with_tls_config(
        url: Url,
        timeout: Duration,
        concurrency: usize,
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            url,
            timeout,
            concurrency: concurrency.max(1),
            tls_config,
        }
    }

    /// Probe a single upstream SOCKS5 proxy endpoint, bounded by `self.timeout`.
    pub async fn probe_one(&self, endpoint: &ProxyEndpoint) -> HealthUpdate {
        let started = Instant::now();
        let outcome = tokio::time::timeout(self.timeout, self.probe_inner(endpoint, started)).await;
        let latency_ms = started.elapsed().as_millis() as u64;

        match outcome {
            Ok(Ok(exit_ip)) => HealthUpdate {
                healthy: true,
                exit_ip,
                latency_ms,
                last_error: None,
            },
            Ok(Err(reason)) => HealthUpdate {
                healthy: false,
                exit_ip: None,
                latency_ms,
                last_error: Some(reason),
            },
            Err(_) => HealthUpdate {
                healthy: false,
                exit_ip: None,
                latency_ms,
                last_error: Some(format!(
                    "health check via {} timed out after {}ms",
                    endpoint.endpoint_label(),
                    self.timeout.as_millis()
                )),
            },
        }
    }

    /// Probe `entries` concurrently up to `self.concurrency`, updating each entry in `pool` immediately as it finishes.
    pub async fn probe_entries(&self, pool: &ProxyPool, entries: Vec<ProxyEntry>) {
        if entries.is_empty() {
            return;
        }

        let semaphore = Arc::new(Semaphore::new(self.concurrency));
        let mut join_set = JoinSet::new();

        for entry in entries {
            let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                break;
            };
            let checker = self.clone();
            let pool = pool.clone();
            join_set.spawn(async move {
                let _permit = permit;
                let update = checker.probe_one(&entry.endpoint).await;
                if update.healthy {
                    tracing::debug!(
                        endpoint = %entry.endpoint.endpoint_label(),
                        exit_ip = ?update.exit_ip,
                        latency_ms = update.latency_ms,
                        "proxy health probe succeeded"
                    );
                } else {
                    tracing::warn!(
                        endpoint = %entry.endpoint.endpoint_label(),
                        latency_ms = update.latency_ms,
                        reason = ?update.last_error,
                        "proxy health probe failed"
                    );
                }
                pool.update_health(entry.id, update);
            });
        }

        while join_set.join_next().await.is_some() {}
    }

    async fn probe_inner(
        &self,
        endpoint: &ProxyEndpoint,
        started: Instant,
    ) -> Result<Option<String>, String> {
        let label = endpoint.endpoint_label();
        let scheme = self.url.scheme();
        if !matches!(scheme, "http" | "https") {
            return Err(format!("unsupported health check URL scheme: {scheme}"));
        }

        let raw_host = self
            .url
            .host_str()
            .ok_or_else(|| "health check URL missing host".to_string())?;
        // Strip IPv6 brackets kept by `url::Url::host_str()` before building TargetAddr / ServerName.
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host);
        let port = self
            .url
            .port_or_known_default()
            .ok_or_else(|| "health check URL missing port".to_string())?;

        let target = TargetAddr::from_host_port(host, port)
            .map_err(|e| format!("invalid health check target: {e}"))?;

        let remaining = self.timeout.saturating_sub(started.elapsed());
        let tcp = connect_tcp_single(endpoint, &target, remaining)
            .await
            .map_err(|e| format!("SOCKS5 connect via {label} failed: {e}"))?;

        let host_header = match self.url.port() {
            Some(p) => format!("{raw_host}:{p}"),
            None => raw_host.to_string(),
        };
        let path = if self.url.path().is_empty() {
            "/"
        } else {
            self.url.path()
        };
        let request_uri = match self.url.query() {
            Some(q) => format!("{path}?{q}"),
            None => path.to_string(),
        };

        if scheme == "https" {
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|_| "invalid TLS server name in health check URL".to_string())?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("TLS handshake via {label} failed: {e}"))?;
            send_health_http_request(tls_stream, &request_uri, &host_header, &self.url, &label)
                .await
        } else {
            send_health_http_request(tcp, &request_uri, &host_header, &self.url, &label).await
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn send_health_http_request<S>(
    stream: S,
    request_uri: &str,
    host_header: &str,
    url: &Url,
    label: &str,
) -> Result<Option<String>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| format!("HTTP handshake via {label} failed: {e}"))?;

    let label_owned = label.to_string();
    let _conn_guard = AbortOnDrop(tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(
                endpoint = %label_owned,
                error = %err,
                "health check HTTP connection ended"
            );
        }
    }));

    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri(request_uri)
        .header(http::header::HOST, host_header)
        .header(http::header::CONNECTION, "close")
        .header(http::header::USER_AGENT, "proxy-rotator-healthcheck/0.1")
        .body(Empty::<Bytes>::new())
        .map_err(|e| format!("failed to build health check request: {e}"))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("HTTP request via {label} failed: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("health check returned HTTP {}", status.as_u16()));
    }

    let content_type = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut body = resp.into_body();
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| format!("failed reading health check body: {e}"))?;
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > MAX_HEALTH_BODY_BYTES {
                return Err(format!(
                    "health check response body exceeded {MAX_HEALTH_BODY_BYTES} bytes"
                ));
            }
            buf.extend_from_slice(data);
        }
    }

    validate_health_body(url, content_type.as_deref(), &buf)
}

/// Validate a health-check HTTP 2xx body, extracting an `exit_ip` when JSON is expected.
pub fn validate_health_body(
    url: &Url,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<Option<String>, String> {
    let expects_json = url.query_pairs().any(|(k, v)| k == "format" && v == "json")
        || content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));

    if !expects_json {
        return Ok(None);
    }

    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| format!("invalid JSON health check response: {e}"))?;
    let ip_str = value
        .get("ip")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "health check JSON missing string field \"ip\"".to_string())?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| "health check JSON field \"ip\" is not a valid IP address".to_string())?;
    Ok(Some(ip.to_string()))
}

/// Periodically probe all entries in `pool`, running an immediate initial sweep on startup.
pub async fn run_health_loop(
    pool: ProxyPool,
    checker: HealthChecker,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }

    let interval = if interval.is_zero() {
        Duration::from_millis(1)
    } else {
        interval
    };
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => break,
            _ = ticker.tick() => {}
        }
        if *shutdown.borrow() {
            break;
        }

        let entries = pool.all_entries();
        if entries.is_empty() {
            continue;
        }

        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => break,
            _ = checker.probe_entries(&pool, entries) => {}
        }
    }
}

/// Poll `proxy_file` every `poll_interval`, reconcile changes into `pool`, and immediately probe newly added proxies.
pub async fn run_reload_loop(
    pool: ProxyPool,
    checker: HealthChecker,
    proxy_file: PathBuf,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }

    let poll_interval = if poll_interval.is_zero() {
        Duration::from_millis(1)
    } else {
        poll_interval
    };
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut state = ReloadState::default();
    let mut probe_tasks = JoinSet::new();

    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => break,
            _ = ticker.tick() => {}
        }
        if *shutdown.borrow() {
            break;
        }

        while probe_tasks.try_join_next().is_some() {}

        if let Some(newly_added) = poll_proxy_file(&pool, &proxy_file, &mut state).await {
            if !newly_added.is_empty() {
                let pool = pool.clone();
                let checker = checker.clone();
                probe_tasks.spawn(async move {
                    checker.probe_entries(&pool, newly_added).await;
                });
            }
        }
    }

    probe_tasks.abort_all();
}

#[derive(Default)]
struct ReloadState {
    last_meta: Option<(SystemTime, u64)>,
    last_read_at: Option<SystemTime>,
    last_bytes: Option<Vec<u8>>,
}

async fn poll_proxy_file(
    pool: &ProxyPool,
    proxy_file: &Path,
    state: &mut ReloadState,
) -> Option<Vec<ProxyEntry>> {
    poll_proxy_file_at(pool, proxy_file, state, SystemTime::now()).await
}

async fn poll_proxy_file_at(
    pool: &ProxyPool,
    proxy_file: &Path,
    state: &mut ReloadState,
    now: SystemTime,
) -> Option<Vec<ProxyEntry>> {
    let meta = match tokio::fs::metadata(proxy_file).await {
        Ok(meta) => meta,
        Err(err) => {
            tracing::warn!(
                path = %proxy_file.display(),
                error = %err,
                "failed to stat proxy file; keeping existing pool"
            );
            state.last_meta = None;
            state.last_read_at = None;
            return None;
        }
    };

    let mtime = meta.modified().ok();
    let meta_len = meta.len();
    if let (Some(mt), Some((prev_mt, prev_len)), Some(prev_read_at)) =
        (mtime, state.last_meta, state.last_read_at)
    {
        // Only trust unchanged (mtime, len) when the previous read occurred after the 2s coarse-mtime window.
        let prev_read_past_racy_window = prev_read_at
            .duration_since(mt)
            .is_ok_and(|age| age >= Duration::from_secs(2));
        if prev_read_past_racy_window
            && mt == prev_mt
            && meta_len == prev_len
            && state.last_bytes.is_some()
        {
            return None;
        }
    }

    let read_at = now;
    let bytes = match tokio::fs::read(proxy_file).await {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(
                path = %proxy_file.display(),
                error = %err,
                "failed to read proxy file; keeping existing pool"
            );
            state.last_meta = None;
            state.last_read_at = None;
            return None;
        }
    };

    let (next_meta, next_read_at) = if bytes.len() as u64 == meta_len {
        (mtime.map(|mt| (mt, meta_len)), Some(read_at))
    } else {
        (None, None)
    };

    if state.last_bytes.as_deref() == Some(bytes.as_slice()) {
        state.last_meta = next_meta;
        state.last_read_at = next_read_at;
        return None;
    }

    let content = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(
                path = %proxy_file.display(),
                error = %err,
                "proxy file is not valid UTF-8; keeping existing pool"
            );
            state.last_meta = None;
            state.last_read_at = None;
            return None;
        }
    };

    let parsed = parse_proxy_str(content);
    if !parsed.skipped_lines.is_empty() {
        tracing::warn!(
            path = %proxy_file.display(),
            skipped_lines = ?parsed.skipped_lines,
            "proxy file contained malformed lines that were skipped"
        );
    }

    state.last_meta = next_meta;
    state.last_read_at = next_read_at;
    state.last_bytes = Some(bytes);

    let newly_added = pool.reconcile_endpoints(parsed.endpoints);
    let total = pool.all_entries().len();
    if total == 0 {
        tracing::warn!(
            path = %proxy_file.display(),
            "proxy pool is empty after reload"
        );
    } else {
        tracing::info!(
            path = %proxy_file.display(),
            total,
            added = newly_added.len(),
            "reloaded proxy file"
        );
    }

    Some(newly_added)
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
    fn test_health_checker_new_builds_webpki_tls_config() {
        let url = Url::parse("https://api64.ipify.org?format=json").unwrap();
        let checker = HealthChecker::new(url, Duration::from_secs(5), 0);
        assert_eq!(checker.concurrency, 1);
    }

    fn write_with_mtime(path: &Path, content: &str, mtime: SystemTime) {
        std::fs::write(path, content).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(mtime).unwrap();
    }

    #[tokio::test]
    async fn test_reload_detects_same_mtime_and_len_after_racy_read_and_caches_afterward() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_file = dir.path().join("proxies.txt");
        let base_mtime = SystemTime::now() - Duration::from_secs(30);

        // Poll 1 reads within the 2s racy window (read_at - mtime == 100ms < 2s).
        write_with_mtime(&proxy_file, "10.0.0.1:1080\n", base_mtime);
        let pool = ProxyPool::new(vec![]);
        let mut state = ReloadState::default();

        let added1 = poll_proxy_file_at(
            &pool,
            &proxy_file,
            &mut state,
            base_mtime + Duration::from_millis(100),
        )
        .await
        .expect("initial read should reconcile");
        assert_eq!(added1.len(), 1);
        assert_eq!(added1[0].endpoint.endpoint_label(), "10.0.0.1:1080");

        // Overwrite with identical byte length and identical mtime (coarse FS edit inside racy window).
        write_with_mtime(&proxy_file, "10.0.0.2:1080\n", base_mtime);

        // Poll 2 runs 5s later (now - mtime == 5s >= 2s, but prev_read_at - mtime == 100ms < 2s):
        // must NOT skip reading and must detect the update!
        let added2 = poll_proxy_file_at(
            &pool,
            &proxy_file,
            &mut state,
            base_mtime + Duration::from_secs(5),
        )
        .await
        .expect("post-racy poll must re-read and detect same-(mtime, len) edit");
        assert_eq!(added2.len(), 1);
        assert_eq!(added2[0].endpoint.endpoint_label(), "10.0.0.2:1080");
        assert_eq!(
            pool.all_entries()[0].endpoint.endpoint_label(),
            "10.0.0.2:1080"
        );

        // Poll 3 after prev_read_at >= mtime + 2s must hit the (mtime, len) fast-path and skip fs::read
        // (verified by observing unchanged pool even when mtime/len are held constant).
        write_with_mtime(&proxy_file, "10.0.0.3:1080\n", base_mtime);
        let skipped = poll_proxy_file_at(
            &pool,
            &proxy_file,
            &mut state,
            base_mtime + Duration::from_secs(10),
        )
        .await;
        assert!(skipped.is_none());
        assert_eq!(
            pool.all_entries()[0].endpoint.endpoint_label(),
            "10.0.0.2:1080"
        );
    }
}
