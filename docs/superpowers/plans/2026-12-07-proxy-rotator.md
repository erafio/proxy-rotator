# Rust Proxy Rotator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a containerized Rust HTTP/HTTPS and SOCKS5 (TCP + conditional `UDP ASSOCIATE`) proxy rotator that round-robins outbound traffic across a hot-reloaded SOCKS5 proxy file with active `https://api64.ipify.org?format=json` health checks and cross-project Docker networking.

**Architecture:** A single async `tokio` Rust binary runs two inbound proxy listeners (`HTTP_BIND` on `:8080`, `SOCKS5_BIND` on `:1080`), an internal admin server (`ADMIN_BIND` on `:9090`), a bounded-concurrency background health-checker using our own SOCKS5 client + `tokio-rustls` (`webpki-roots`, zero OpenSSL), and a polling file reloader — all coordinated through one shared `ProxyPool` with a global `AtomicUsize` round-robin counter. Containers in unrelated Docker Compose projects connect via a shared external Docker network (`proxy-net`) using hostname `proxy-rotator`.

**Tech Stack:** Rust (edition 2021), `tokio`, `socket2`, `hyper` 1.x + `hyper-util` + `http` + `http-body-util` + `bytes`, `rustls` (`ring`) + `tokio-rustls` + `webpki-roots` + `rustls-pki-types`, `serde` + `serde_json`, `url`, `tracing` + `tracing-subscriber`, `thiserror`, dev-only `tempfile` + `rcgen`; multi-stage `Dockerfile` (`rust:1-slim-bookworm` -> `debian:bookworm-slim` non-root) + Docker Compose v2.

**Spec:** `docs/superpowers/specs/2026-12-07-proxy-rotator-design.md`

## Global Constraints

- Rust async (`tokio`) + pure-Rust TLS (`rustls` + `ring` + `webpki-roots`); **zero OpenSSL** dependency at build or runtime.
- No inbound proxy auth in v1; no HTTPS MITM; no SOCKS5 `BIND` (`0x02`) or UDP fragmentation reassembly (`FRAG != 0x00`).
- Never publish ports on `0.0.0.0` in `docker-compose.yml` (cross-project access uses external network `proxy-net`, alias `proxy-rotator`).
- Never log or expose upstream `username`/`password` in logs, error messages, or `/status` JSON.
- Always preserve domain names (`ATYP = 0x03`) when dialing upstream SOCKS5 (both TCP `CONNECT` and UDP datagrams) — never resolve target DNS locally on the rotator.
- Never crash-loop when `PROXY_FILE` is missing/empty or 0 proxies are healthy; return HTTP `503` / SOCKS5 `0x01` and recover automatically.
- All 15 env vars from Spec Section 5.7 must use the exact names and defaults (`HTTP_BIND=0.0.0.0:8080`, `SOCKS5_BIND=0.0.0.0:1080`, `ADMIN_BIND=0.0.0.0:9090`, `UDP_ADVERTISE_IP=""`, `UDP_PORT_RANGE=""`, `PROXY_FILE=/config/proxies.txt`, `HEALTH_CHECK_URL=https://api64.ipify.org?format=json`, `HEALTH_CHECK_INTERVAL_SECS=30`, `HEALTH_CHECK_TIMEOUT_SECS=10`, `HEALTH_CHECK_CONCURRENCY=16`, `CONNECT_TIMEOUT_SECS=10`, `IDLE_TIMEOUT_SECS=300`, `MAX_RETRIES=3`, `RELOAD_POLL_INTERVAL_SECS=5`, `RUST_LOG=info`).
- Offline-deterministic test suite: all integration tests run against local mock SOCKS5/HTTP/HTTPS/UDP servers without requiring live internet access. (Note: first `cargo fetch` in this environment needs network once; subsequent `cargo test --offline` runs fully offline.)

## Review Focus

1. **Special credentials & IPv6 syntax in `PROXY_FILE`:** Lines with percent-encoded credentials (`socks5://user:p%40ss@host:1080`), colons in password (`host:port:user:pa:ss`), IPv6 brackets (`socks5://[::1]:1080`), inline blank/comment lines, and malformed lines must parse accurately, deduplicate preserving order, and never leak raw line contents/passwords in warnings → pinned in **Task 1**.
2. **Untrusted/malformed SOCKS5 UDP datagrams:** Packets from an IP other than the TCP control peer, or with `RSV != 0x0000` or `FRAG != 0x00`, must be silently dropped while valid packets from the real client continue working → pinned in **Task 7**.
3. **Plain HTTP keep-alive per-request rotation & header hygiene:** Multiple sequential requests (`GET` + `POST`) over one persistent client connection must rotate across upstream proxies, rewrite absolute-URI to origin-form, preserve `Host`, and strip `Proxy-Connection`/`Proxy-Authorization` before forwarding → pinned in **Task 6**.
4. **Shared-pool poisoning vs dead-proxy eviction:** Target refusal (`REP 0x05`) must pass through with 0 evictions and 0 retries; ambiguous connect failure (`REP 0x04`) must retry without evicting; proxy-layer TCP/auth failure must evict immediately and fail over; `UDP ASSOCIATE` `REP 0x07` must set `udp_supported = Some(false)` without marking the proxy unhealthy for TCP/HTTP → pinned in **Task 4** & **Task 7**.
5. **Hot-reload transient I/O & state preservation:** Transient file read failure keeps the existing pool intact; unchanged proxies keep `healthy`, `exit_ip`, and `udp_supported`; newly added proxies start unverified and are probed immediately; removed proxies disappear immediately; emptied file drops pool to 0 without crashing → pinned in **Task 2** & **Task 5**.

---

## File Structure

- `Cargo.toml`, `.gitignore`: Crate manifest (lib + binary `proxy-rotator`).
- `src/config.rs`: `Config`, `UdpPortRange`, env parsing & validation.
- `src/parser.rs`: `ProxyEndpoint`, `ProxyAuth` (redacted `Display`/`Debug`), `parse_proxy_str`, `parse_proxy_file`.
- `src/pool.rs`: `ProxyPool`, `ProxyId`, `HealthUpdate`, `ProxyStatusView`, `PoolStatusSnapshot`, atomic round-robin & hot-reload reconciliation.
- `src/io_util.rs`: `configure_tcp_keepalive`, `copy_bidirectional_idle`.
- `src/socks5_proto.rs`: RFC 1928/1929 frame types (`TargetAddr`, `Socks5Command`, `Socks5Reply`, `UdpHeader`) & async codecs.
- `src/upstream.rs`: Upstream SOCKS5 client (`connect_tcp_single`, `udp_associate_single`), 3-tier `UpstreamError`, `dial_tcp_with_failover`, `dial_udp_with_failover`.
- `src/health.rs`: `HealthChecker` (HTTPS/HTTP `GET` over upstream SOCKS5 + `rustls`, JSON `ip` check & `exit_ip`), `run_health_loop`, `run_reload_loop`.
- `src/http_proxy.rs`: `serve_http_proxy` (HTTPS `CONNECT` tunnel + plain HTTP/1.1 per-request rotator).
- `src/socks5_proxy.rs`: `serve_socks5_proxy` (TCP `CONNECT` + RFC 1928 Section 7 `UDP ASSOCIATE` relay).
- `src/admin.rs`: `serve_admin` (`GET /healthz`, `GET /status`), `run_healthcheck_cli`.
- `src/lib.rs`, `src/main.rs`: Server assembly (`run_server`), CLI subcommand dispatch (`healthcheck`), tracing init, `SIGTERM`/`SIGINT` shutdown.
- `tests/common/mod.rs`: Reusable local mock SOCKS5 upstream (auth, TCP, UDP, forced REP errors, stall) + mock HTTP/HTTPS/UDP targets.
- `tests/health_and_reload.rs`, `tests/http_proxy.rs`, `tests/socks5_proxy.rs`, `tests/admin_and_shutdown.rs`: End-to-end integration tests.
- `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `docker-compose.override.yml.example`, `config/proxies.txt.example`, `README.md`: Containerization & cross-project usage docs.

---

### Task 1: Crate Scaffold, Configuration (`config.rs`) & Proxy File Parser (`parser.rs`)

**Files:**
- Create: `Cargo.toml`, `.gitignore`, `src/lib.rs`, `src/config.rs`, `src/parser.rs`

**Interfaces:**
- Produces (`config`):
  - `pub struct UdpPortRange { pub start: u16, pub end: u16 }` (`start <= end`, non-zero)
  - `pub struct Config` with fields: `http_bind: SocketAddr`, `socks5_bind: SocketAddr`, `admin_bind: Option<SocketAddr>`, `udp_advertise_ip: Option<IpAddr>`, `udp_port_range: Option<UdpPortRange>`, `proxy_file: PathBuf`, `health_check_url: Url`, `health_check_interval: Duration`, `health_check_timeout: Duration`, `health_check_concurrency: usize`, `connect_timeout: Duration`, `idle_timeout: Option<Duration>`, `max_retries: usize`, `reload_poll_interval: Duration`
  - `Config::from_env() -> Result<Self, ConfigError>` and `Config::from_map(vars: &HashMap<String, String>) -> Result<Self, ConfigError>`
- Produces (`parser`):
  - `pub struct ProxyAuth { pub username: String, pub password: String }` (custom `Debug` redacting password)
  - `pub struct ProxyEndpoint { pub host: String, pub port: u16, pub auth: Option<ProxyAuth> }` (`Clone, PartialEq, Eq, Hash`, `Display` & `Debug` print only `host:port`, `pub fn endpoint_label(&self) -> String`)
  - `pub struct ParseResult { pub endpoints: Vec<ProxyEndpoint>, pub skipped_lines: Vec<usize> }`
  - `pub fn parse_proxy_str(content: &str) -> ParseResult`
  - `pub fn parse_proxy_file(path: &Path) -> io::Result<ParseResult>`

- [ ] **Step 1: Scaffold `Cargo.toml`, `.gitignore`, and minimal `src/lib.rs`**

  Create `Cargo.toml` (package `proxy-rotator`, edition `2021`) with dependencies: `tokio` (`rt-multi-thread`, `macros`, `net`, `time`, `io-util`, `sync`, `signal`, `fs`), `socket2 = "0.5"`, `hyper` (`http1`, `client`, `server`), `hyper-util` (`tokio`), `http = "1"`, `http-body-util = "0.1"`, `bytes = "1"`, `rustls` (`default-features = false`, `features = ["ring", "std", "tls12"]`), `tokio-rustls` (`default-features = false`, `features = ["ring", "tls12"]`), `webpki-roots = "0.26"`, `rustls-pki-types = "1"`, `serde` (`derive`), `serde_json = "1"`, `url = "2"`, `tracing = "0.1"`, `tracing-subscriber` (`env-filter`), `thiserror = "2"`, and dev-dependencies `tempfile = "3"`, `rcgen = "0.13"`.
  Create `.gitignore` ignoring `/target`, `config/proxies.txt`, `docker-compose.override.yml`.
  Expose `pub mod config; pub mod parser;` in `src/lib.rs` with empty stub modules.
  Fetch dependencies once (`cargo fetch` — may require network permission outside sandbox).

- [ ] **Step 2: Write failing unit tests in `src/config.rs` and `src/parser.rs`**

  In `src/config.rs` (`#[cfg(test)] mod tests`):
  - `test_defaults_match_spec`: `Config::from_map(&HashMap::new())` produces `http_bind == 0.0.0.0:8080`, `socks5_bind == 0.0.0.0:1080`, `admin_bind == Some(0.0.0.0:9090)`, `udp_advertise_ip == None`, `udp_port_range == None`, `proxy_file == "/config/proxies.txt"`, `health_check_url == "https://api64.ipify.org/?format=json"` (normalized by `Url`), `health_check_interval == 30s`, `health_check_timeout == 10s`, `health_check_concurrency == 16`, `connect_timeout == 10s`, `idle_timeout == Some(300s)`, `max_retries == 3`, `reload_poll_interval == 5s`.
  - `test_disable_admin_and_idle_timeout_and_parse_udp_range`: `ADMIN_BIND=""` → `None`; `IDLE_TIMEOUT_SECS="0"` → `None`; `UDP_PORT_RANGE="30000-30100"` → `Some(UdpPortRange { start: 30000, end: 30100 })`; `UDP_ADVERTISE_IP="127.0.0.1"` → `Some(127.0.0.1)`.
  - `test_rejects_invalid_udp_range_and_zero_concurrency`: `UDP_PORT_RANGE="30100-30000"` and `HEALTH_CHECK_CONCURRENCY="0"` return `Err`.

  In `src/parser.rs` (`#[cfg(test)] mod tests`) *(covers Review Focus #1)*:
  - `test_parses_all_four_formats_comments_blanks_and_deduplicates`: parses `socks5://1.1.1.1:1080`, `socks5h://user:p%40ss@proxy.local:1081`, `2.2.2.2:1082`, `3.3.3.3:1083:alice:pa:ss`, `socks5://[::1]:1084`, blank lines, `# comment`, and a duplicate of `1.1.1.1:1080`; asserts 5 unique endpoints in original order, percent-decoded password `"p@ss"`, colon-preserving password `"pa:ss"`, IPv6 host `"::1"`.
  - `test_skips_malformed_lines_and_redacts_credentials`: includes invalid lines (`not-a-proxy`, `http://1.1.1.1:8080`, `bad:port:user:secret123`); asserts `skipped_lines` records their 1-based line numbers, and `format!("{ep} {ep:?}")` for an authenticated endpoint NEVER contains its username or password.

- [ ] **Step 3: Run tests to verify failure**

  Run: `cargo test --lib`
  Expected: FAIL (compile error / unimplemented stubs).

- [ ] **Step 4: Implement `src/config.rs` and `src/parser.rs`**

  - `config.rs`: parse all 15 env vars from `Config::from_map`; reject `0` for `HEALTH_CHECK_CONCURRENCY`, `HEALTH_CHECK_INTERVAL_SECS`, `HEALTH_CHECK_TIMEOUT_SECS`, `CONNECT_TIMEOUT_SECS`, `MAX_RETRIES`, `RELOAD_POLL_INTERVAL_SECS`; reject non-`http`/`https` schemes for `HEALTH_CHECK_URL`; parse `UDP_PORT_RANGE` (`start-end`, `start >= 1 && start <= end`).
  - `parser.rs`: trim lines, skip empty or `#`-prefixed lines; if line contains `://`, parse with `url::Url` allowing only `socks5` and `socks5h` schemes (strip brackets around IPv6 host if any, percent-decode username/password); otherwise support `host:port` and `host:port:user:pass` (splitting on `:` via `splitn(4, ':')` for non-IPv6, and bracketed `[ipv6]:port` when starting with `[`); deduplicate via `HashSet` preserving order; `Display` and `Debug` on `ProxyEndpoint` emit only `host:port` (or `[ipv6]:port`) and never credentials.

- [ ] **Step 5: Run tests to verify pass and commit**

  Run: `cargo test --lib`
  Expected: PASS (all config + parser unit tests green).
  Commit: `git add Cargo.toml Cargo.lock .gitignore src/lib.rs src/config.rs src/parser.rs && git commit -m "feat: scaffold crate with config and proxy file parser"`

---

### Task 2: Shared `ProxyPool` (Round-Robin, Health & UDP State, Hot-Reload Reconciliation)

**Files:**
- Create: `src/pool.rs`
- Modify: `src/lib.rs` (export `pub mod pool;`)

**Interfaces:**
- Consumes: `crate::parser::ProxyEndpoint`
- Produces (`pool`):
  - `pub type ProxyId = u64;`
  - `pub struct ProxyEntry { pub id: ProxyId, pub endpoint: ProxyEndpoint }`
  - `pub struct HealthUpdate { pub healthy: bool, pub exit_ip: Option<String>, pub latency_ms: u64, pub last_error: Option<String> }`
  - `pub struct ProxyStatusView { pub endpoint: String, pub healthy: bool, pub exit_ip: Option<String>, pub udp_supported: Option<bool>, pub last_check_ms: Option<u64>, pub last_error: Option<String> }` (`Serialize`)
  - `pub struct PoolStatusSnapshot { pub total: usize, pub healthy: usize, pub unhealthy: usize, pub proxies: Vec<ProxyStatusView> }` (`Serialize`)
  - `pub struct ProxyPool` (`Clone` via internal `Arc`):
    - `pub fn new(initial: Vec<ProxyEndpoint>) -> Self`
    - `pub fn all_entries(&self) -> Vec<ProxyEntry>`
    - `pub fn healthy_count(&self) -> usize`
    - `pub fn next_healthy_candidates(&self, max_count: usize) -> Vec<ProxyEntry>` (rotates start index with global `AtomicUsize`, returns up to `max_count` unique healthy proxies in ring order)
    - `pub fn next_udp_candidates(&self) -> Vec<ProxyEntry>` (rotates start index with the same global `AtomicUsize`, returns all healthy proxies where `udp_supported != Some(false)` in ring order)
    - `pub fn update_health(&self, id: ProxyId, update: HealthUpdate)` (if transitioning from `!healthy` -> `healthy`, resets `udp_supported = None`)
    - `pub fn mark_unhealthy(&self, id: ProxyId, reason: String)`
    - `pub fn set_udp_supported(&self, id: ProxyId, supported: bool)`
    - `pub fn reconcile_endpoints(&self, next: Vec<ProxyEndpoint>) -> Vec<ProxyEntry>` (keeps existing entries' `healthy`/`exit_ip`/`udp_supported`, removes missing entries, inserts new entries as `healthy: false` and returns those newly added `ProxyEntry`s for immediate probing)
    - `pub fn status_snapshot(&self) -> PoolStatusSnapshot`

- [ ] **Step 1: Write failing unit tests in `src/pool.rs`** *(covers Review Focus #5 state preservation)*

  - `test_round_robin_rotates_evenly_across_healthy_only`: 3 proxies, mark #0 and #2 healthy (#1 unhealthy); 4 calls to `next_healthy_candidates(1)` yield `[#0, #2, #0, #2]`; `next_healthy_candidates(3)` returns 2 unique healthy proxies starting at the next ring slot.
  - `test_mark_unhealthy_evicts_immediately_and_recovery_resets_udp`: `mark_unhealthy` removes proxy from `next_healthy_candidates`; `set_udp_supported(id, false)` excludes it from `next_udp_candidates` while keeping it in `next_healthy_candidates`; later `update_health(..., healthy: true)` after an unhealthy period resets `udp_supported` back to `None`.
  - `test_reconcile_preserves_existing_state_removes_deleted_returns_new`: initial `[A, B]` where `A` is healthy (`exit_ip = "1.2.3.4"`, `udp_supported = Some(true)`); reconcile with `[A, C]`; returns `[C]`; `A` keeps `healthy=true, exit_ip=Some("1.2.3.4"), udp_supported=Some(true)`; `B` is gone; `C` is present with `healthy=false`.
  - `test_status_snapshot_redacts_credentials`: authenticated proxy `socks5://secretuser:secretpass@1.2.3.4:1080` serializes via `serde_json::to_string(&pool.status_snapshot())` containing `"1.2.3.4:1080"` and neither `"secretuser"` nor `"secretpass"`.

- [ ] **Step 2: Run tests to verify failure**

  Run: `cargo test --lib pool`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/pool.rs`**

  Use `std::sync::RwLock<PoolInner>` + `AtomicUsize` (counter) + `AtomicU64` (monotonic `ProxyId` generator). Store entries in order (`Vec<InternalProxy>`) keyed by `ProxyEndpoint` during `reconcile_endpoints` so order matches the file. Keep lock critical sections O(N) pure-memory with no `.await` inside locks.

- [ ] **Step 4: Run tests to verify pass and commit**

  Run: `cargo test --lib pool`
  Expected: PASS.
  Commit: `git add src/lib.rs src/pool.rs && git commit -m "feat: implement shared round-robin ProxyPool with health and UDP tracking"`

---

### Task 3: SOCKS5 Wire Codec (`socks5_proto.rs`) & Idle-Timed I/O (`io_util.rs`)

**Files:**
- Create: `src/socks5_proto.rs`, `src/io_util.rs`
- Modify: `src/lib.rs` (export `pub mod io_util; pub mod socks5_proto;`)

**Interfaces:**
- Produces (`io_util`):
  - `pub fn configure_tcp_keepalive(stream: &TcpStream)` (60s idle, 15s interval via `socket2::SockRef`)
  - `pub async fn copy_bidirectional_idle<A, B>(a: &mut A, b: &mut B, idle_timeout: Option<Duration>) -> io::Result<(u64, u64)>` where `A, B: AsyncRead + AsyncWrite + Unpin`
- Produces (`socks5_proto`):
  - `pub enum TargetAddr { Ipv4(Ipv4Addr, u16), Domain(String, u16), Ipv6(Ipv6Addr, u16) }` (`Clone, Debug, PartialEq, Eq`, plus `pub fn from_host_port(host: &str, port: u16) -> Result<Self, ProtoError>`)
  - `pub enum Socks5Command { Connect = 0x01, Bind = 0x02, UdpAssociate = 0x03 }`
  - `pub enum Socks5Reply { Succeeded = 0x00, GeneralFailure = 0x01, RulesetDenied = 0x02, NetworkUnreachable = 0x03, HostUnreachable = 0x04, ConnectionRefused = 0x05, TtlExpired = 0x06, CommandNotSupported = 0x07, AddressTypeNotSupported = 0x08 }` (`pub fn from_byte(b: u8) -> Self`, `pub fn as_byte(self) -> u8`)
  - `pub struct UdpHeader { pub target: TargetAddr }`
  - `pub async fn read_target_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr, ProtoError>`
  - `pub fn encode_target_addr(addr: &TargetAddr, out: &mut Vec<u8>) -> Result<(), ProtoError>`
  - `pub async fn write_reply<W: AsyncWrite + Unpin>(w: &mut W, rep: u8, bind_addr: &TargetAddr) -> io::Result<()>`
  - `pub fn parse_udp_datagram(buf: &[u8]) -> Result<(TargetAddr, &[u8]), ProtoError>` (rejects `RSV != 0x0000`, `FRAG != 0x00`, truncated/invalid `ATYP`)
  - `pub fn encode_udp_datagram(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>, ProtoError>`

- [ ] **Step 1: Write failing unit tests in `src/socks5_proto.rs` and `src/io_util.rs`**

  In `src/socks5_proto.rs`:
  - `test_roundtrip_target_addr_ipv4_domain_ipv6`: encodes & reads back `Ipv4`, `Domain("api64.ipify.org", 443)`, `Ipv6`; verifies `from_host_port("example.com", 80)` yields `Domain` (not resolved IP) and `from_host_port("127.0.0.1", 80)` yields `Ipv4`.
  - `test_udp_datagram_parse_and_reject_invalid_rsv_or_frag`: round-trips valid `ATYP=0x03` UDP datagram; rejects `RSV != 0x0000`, rejects `FRAG = 0x01`, rejects truncated buffer.

  In `src/io_util.rs`:
  - `test_copy_bidirectional_idle_transfers_both_ways`: transfers payload both directions over `tokio::io::duplex` and returns exact byte counts.
  - `test_copy_bidirectional_idle_times_out_when_stalled`: stalls both sides with `idle_timeout = Some(Duration::from_millis(80))`; asserts `Err` with `io::ErrorKind::TimedOut` within < 500ms; also verifies active traffic resets the idle timer past the initial timeout window.

- [ ] **Step 2: Run tests to verify failure**

  Run: `cargo test --lib socks5_proto io_util`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/socks5_proto.rs` and `src/io_util.rs`**

  - `socks5_proto.rs`: strict RFC 1928 binary framing (domain length <= 255).
  - `io_util.rs`: when `idle_timeout` is `None`, delegate directly to `tokio::io::copy_bidirectional`. When `Some(timeout)`, run a `tokio::select!` pump reading both halves into 16 KiB buffers, flushing writes and resetting a `tokio::time::Sleep` deadline on every non-zero read, handling half-close (`shutdown()` on the write half when a side reaches EOF) cleanly and returning `io::ErrorKind::TimedOut` on idle expiry.

- [ ] **Step 4: Run tests to verify pass and commit**

  Run: `cargo test --lib socks5_proto io_util`
  Expected: PASS.
  Commit: `git add src/lib.rs src/socks5_proto.rs src/io_util.rs && git commit -m "feat: add SOCKS5 wire codecs and idle-timed bidirectional I/O"`

---

### Task 4: Upstream SOCKS5 Client, 3-Tier Failover Dialer & Shared Mock Test Harness

**Files:**
- Create: `src/upstream.rs`, `tests/common/mod.rs`
- Modify: `src/lib.rs` (export `pub mod upstream;`)

**Interfaces:**
- Consumes: `crate::parser::ProxyEndpoint`, `crate::pool::{ProxyEntry, ProxyPool}`, `crate::socks5_proto::{TargetAddr, read_target_addr, encode_target_addr}`, `crate::io_util::configure_tcp_keepalive`
- Produces (`upstream`):
  - `pub enum UpstreamError { ProxyFailure { reason: String, timed_out: bool }, TargetRefused { rep: u8 }, AmbiguousConnect { rep: Option<u8>, timed_out: bool }, UdpUnsupported { rep: u8 } }`
  - `pub struct UdpAssociation { pub control_tcp: TcpStream, pub relay_addr: SocketAddr }`
  - `pub struct DialResult<T> { pub entry: ProxyEntry, pub value: T }`
  - `pub enum FailoverError { EmptyPool, TargetRefused(u8), AllAttemptsFailed { last_rep: Option<u8>, all_timed_out: bool }, UdpNotSupported }`
  - `pub async fn connect_tcp_single(endpoint: &ProxyEndpoint, target: &TargetAddr, timeout: Duration) -> Result<TcpStream, UpstreamError>`
  - `pub async fn udp_associate_single(endpoint: &ProxyEndpoint, timeout: Duration) -> Result<UdpAssociation, UpstreamError>`
  - `pub async fn dial_tcp_with_failover(pool: &ProxyPool, target: &TargetAddr, connect_timeout: Duration, max_retries: usize) -> Result<DialResult<TcpStream>, FailoverError>`
  - `pub async fn dial_udp_with_failover(pool: &ProxyPool, connect_timeout: Duration, max_retries: usize) -> Result<DialResult<UdpAssociation>, FailoverError>`

- [ ] **Step 1: Build local mock SOCKS5 upstream server in `tests/common/mod.rs`**

  Provide `MockSocks5Server` configurable with:
  - `required_auth: Option<(String, String)>`
  - `forced_connect_rep: Option<u8>` (e.g., `Some(0x05)` or `Some(0x04)`)
  - `allow_udp: bool` (if `false`, responds `REP = 0x07` to `CMD = 0x03`; if `true`, binds local UDP socket, returns `0.0.0.0:port` or `127.0.0.1:port` per `return_unspecified_udp_bnd: bool`, relays SOCKS5 UDP packets to target and back, closes when TCP control closes)
  - `connect_delay: Duration` (for timeout tests)
  - `recorded_targets: Arc<Mutex<Vec<TargetAddr>>>` + `connect_count: Arc<AtomicUsize>` so tests can assert exact remote-DNS `TargetAddr::Domain` forwarding and round-robin distribution!
  Also provide `spawn_mock_http_server` (echoes request URI, method, headers, body, and optional fixed JSON `{"ip":"..."}`) and `spawn_mock_udp_echo_server`.

- [ ] **Step 2: Write failing tests in `src/upstream.rs` (or `tests/upstream_failover.rs`)** *(covers Review Focus #4)*

  - `test_connect_tcp_single_with_auth_and_domain_forwarding`: verifies RFC 1929 auth succeeds, wrong password returns `UpstreamError::ProxyFailure`, and `TargetAddr::Domain` arrives intact at mock upstream (no local DNS resolution).
  - `test_failover_3_tier_error_taxonomy`:
    - Tier 1 (`ProxyFailure`, e.g., closed upstream port or bad auth): evicts bad proxy immediately (`healthy_count` drops by 1) and succeeds on next healthy proxy.
    - Tier 2 (`TargetRefused(0x05)`): returns `FailoverError::TargetRefused(0x05)` immediately with **0 evictions** and **1 total attempt** (no retries).
    - Tier 3 (`AmbiguousConnect { rep: Some(0x04) }`): retries next healthy proxy up to `max_retries` WITHOUT evicting the first proxy (`healthy_count` stays unchanged).
  - `test_udp_failover_skips_0x07_without_evicting_from_tcp_and_substitutes_unspecified_bnd`: pool has 4 healthy proxies — first 3 return `0x07` on `UDP ASSOCIATE`, 4th supports UDP (and returns `0.0.0.0:port`); with `max_retries = 2`, the **very first** `dial_udp_with_failover` skips all 3 unsupported proxies, marks them `udp_supported = Some(false)`, leaves all 4 healthy for TCP (`healthy_count() == 4`), succeeds on proxy #4, and resolves `relay_addr` to `127.0.0.1:<port>`.

- [ ] **Step 3: Run tests to verify failure**

  Run: `cargo test --test upstream_failover`
  Expected: FAIL.

- [ ] **Step 4: Implement `src/upstream.rs`**

  - `connect_tcp_single`:
    - Phase A (Proxy-layer): `TcpStream::connect((host, port))` + `configure_tcp_keepalive` + SOCKS5 greeting (`0x00` if no auth, `0x02` if auth) + RFC 1929 username/password exchange, all bounded by remaining timeout. Any I/O, EOF, timeout, or rejected auth returns `UpstreamError::ProxyFailure`.
    - Phase B (`CONNECT`): write `0x05, 0x01, 0x00, target_addr`, read reply header + `BND.ADDR`. Timeout waiting for reply returns `UpstreamError::AmbiguousConnect { rep: None, timed_out: true }`. EOF/malformed reply returns `UpstreamError::ProxyFailure`. `REP == 0x00` returns `Ok(stream)`. `REP` in `{0x02, 0x05, 0x06, 0x08}` returns `UpstreamError::TargetRefused { rep }`. `REP` in `{0x01, 0x03, 0x04}` returns `UpstreamError::AmbiguousConnect { rep: Some(rep), timed_out: false }`.
  - `udp_associate_single`: same Phase A, then sends `CMD = 0x03` with `0.0.0.0:0`. `REP == 0x07 | 0x02` returns `UpstreamError::UdpUnsupported { rep }`. `REP == 0x00` resolves `BND.ADDR` (if `0.0.0.0` or `::`, substitute `control_tcp.peer_addr()?.ip()`; if `Domain`, resolve via `tokio::net::lookup_host`).
  - `dial_tcp_with_failover`: requests `pool.next_healthy_candidates(max_retries)`; applies the exact 3-tier rules above.
  - `dial_udp_with_failover`: iterates `pool.next_udp_candidates()`; `UdpUnsupported` calls `pool.set_udp_supported(id, false)` and continues **without** incrementing `error_attempts`; `ProxyFailure` calls `pool.mark_unhealthy` and increments `error_attempts` (stops at `max_retries`); returns `FailoverError::UdpNotSupported` if every candidate returned `UdpUnsupported` (or pool has healthy TCP proxies but 0 UDP candidates).

- [ ] **Step 5: Run tests to verify pass and commit**

  Run: `cargo test`
  Expected: PASS.
  Commit: `git add src/lib.rs src/upstream.rs tests/common/mod.rs tests/upstream_failover.rs && git commit -m "feat: implement upstream SOCKS5 client and 3-tier failover dialers"`

---

### Task 5: Active Health-Checker (`api64.ipify.org?format=json`) & Hot-Reload Loop (`health.rs`)

**Files:**
- Create: `src/health.rs`, `tests/health_and_reload.rs`
- Modify: `src/lib.rs` (export `pub mod health;`)

**Interfaces:**
- Consumes: `crate::config::Config`, `crate::parser::parse_proxy_file`, `crate::pool::{ProxyPool, ProxyEntry, HealthUpdate}`, `crate::socks5_proto::TargetAddr`, `crate::upstream::connect_tcp_single`
- Produces (`health`):
  - `pub struct HealthChecker` (`Clone`):
    - `pub fn new(url: Url, timeout: Duration, concurrency: usize) -> Self` (uses `rustls::ClientConfig` with `webpki_roots::TLS_SERVER_ROOTS`)
    - `pub fn with_tls_config(url: Url, timeout: Duration, concurrency: usize, tls_config: Arc<rustls::ClientConfig>) -> Self` (for HTTPS integration tests with local CA)
    - `pub async fn probe_one(&self, endpoint: &ProxyEndpoint) -> HealthUpdate`
    - `pub async fn probe_entries(&self, pool: &ProxyPool, entries: Vec<ProxyEntry>)` (bounded by semaphore, updates each proxy in `pool` immediately upon completion)
  - `pub fn validate_health_body(url: &Url, content_type: Option<&str>, body: &[u8]) -> Result<Option<String>, String>`
  - `pub async fn run_health_loop(pool: ProxyPool, checker: HealthChecker, interval: Duration, shutdown: watch::Receiver<bool>)` (runs immediate initial sweep, then every `interval`)
  - `pub async fn run_reload_loop(pool: ProxyPool, checker: HealthChecker, proxy_file: PathBuf, poll_interval: Duration, shutdown: watch::Receiver<bool>)`

- [ ] **Step 1: Write failing tests in `tests/health_and_reload.rs`** *(covers Review Focus #5 + HTTPS JSON validation)*

  - `test_validate_health_body_ipify_json_and_non_json`:
    - `https://api64.ipify.org?format=json` with `{"ip":"203.0.113.7"}` → `Ok(Some("203.0.113.7"))`; IPv6 `{"ip":"2001:db8::1"}` → `Ok(Some("2001:db8::1"))`; invalid IP `{"ip":"not-an-ip"}` or non-JSON HTML → `Err`.
    - Custom non-JSON URL `https://example.com/ok` with `text/plain` body `"OK"` → `Ok(None)`.
  - `test_https_health_check_over_socks5_updates_immediately_and_recovers`: starts local `rcgen`-signed HTTPS mock server returning `{"ip":"198.51.100.42"}`, 1 live mock SOCKS5 upstream + 1 stalled slow SOCKS5 upstream (5s delay); runs `probe_entries` with 1s timeout; verifies live proxy becomes healthy with `exit_ip == Some("198.51.100.42")` within < 300ms (before slow proxy times out!), and slow proxy ends unhealthy.
  - `test_hot_reload_preserves_existing_probes_new_and_survives_missing_file`: writes temp file with `[P1]`, marks `P1` healthy; modifies file to `[P1, P2]` (live mock); `run_reload_loop` detects change, keeps `P1` healthy uninterrupted, probes `P2` immediately to healthy; temporarily deletes file (transient I/O error) and asserts pool keeps `[P1, P2]`; overwrites file with empty content and asserts pool drops to `total == 0` without crashing.

- [ ] **Step 2: Run tests to verify failure**

  Run: `cargo test --test health_and_reload`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/health.rs`**

  - `probe_one`: constructs `TargetAddr::from_host_port(host, port)` from `self.url` (preserving domain for remote DNS!), opens TCP stream via `connect_tcp_single`, wraps with `tokio_rustls::TlsConnector` when scheme is `"https"` (using `ServerName::try_from(host)`), sends HTTP/1.1 `GET <path?query>` with `Host` + `Connection: close` via `hyper::client::conn::http1::handshake`, checks `status.is_success()`, reads body (bounded to e.g. 64 KiB), runs `validate_health_body`. Everything wrapped in `tokio::time::timeout(self.timeout, ...)`.
  - `validate_health_body`: if URL query contains `format=json` OR `content_type` contains `json`, require JSON object `{"ip": "<valid IpAddr>"}` and return `Ok(Some(ip))`; otherwise return `Ok(None)`.
  - `probe_entries`: spawn/join tasks acquiring `Arc<Semaphore>` (`concurrency`), calling `pool.update_health(entry.id, result)` immediately inside each task as soon as it finishes.
  - `run_reload_loop`: tracks last successfully read raw bytes `Option<Vec<u8>>` + `(mtime, len)` fast-path; on read error logs warning and keeps previous pool; on content change calls `parse_proxy_str`, logs warnings for skipped line numbers (never content), calls `pool.reconcile_endpoints`, and immediately spawns `checker.probe_entries(&pool, newly_added)`.

- [ ] **Step 4: Run tests to verify pass and commit**

  Run: `cargo test --test health_and_reload`
  Expected: PASS.
  Commit: `git add src/lib.rs src/health.rs tests/health_and_reload.rs && git commit -m "feat: add active HTTPS/JSON health-checker and file hot-reload loop"`

---

### Task 6: Inbound HTTP/HTTPS Proxy Listener (`http_proxy.rs`)

**Files:**
- Create: `src/http_proxy.rs`, `tests/http_proxy.rs`
- Modify: `src/lib.rs` (export `pub mod http_proxy;`)

**Interfaces:**
- Consumes: `crate::pool::ProxyPool`, `crate::socks5_proto::TargetAddr`, `crate::upstream::{dial_tcp_with_failover, FailoverError}`, `crate::io_util::{configure_tcp_keepalive, copy_bidirectional_idle}`
- Produces (`http_proxy`):
  - `pub struct HttpProxyConfig { pub connect_timeout: Duration, pub idle_timeout: Option<Duration>, pub max_retries: usize }`
  - `pub async fn serve_http_proxy(listener: TcpListener, pool: ProxyPool, cfg: HttpProxyConfig, shutdown: watch::Receiver<bool>) -> io::Result<()>`

- [ ] **Step 1: Write failing integration tests in `tests/http_proxy.rs`** *(covers Review Focus #3)*

  - `test_plain_http_keepalive_rotates_per_request_rewrites_uri_and_strips_proxy_headers`: starts 2 mock SOCKS5 upstreams + 1 mock HTTP target; opens **one** persistent TCP connection to `http_proxy`, sends `GET http://127.0.0.1:<port>/first?a=1 HTTP/1.1` with `Proxy-Authorization: Basic secret` & `Proxy-Connection: keep-alive`, followed on the same TCP connection by `POST http://127.0.0.1:<port>/second HTTP/1.1` with body `"hello"`; asserts upstream #1 got 1 connection and upstream #2 got 1 connection, target received origin-form `/first?a=1` and `/second` with body `"hello"`, and neither `Proxy-Authorization` nor `Proxy-Connection` reached the target.
  - `test_https_connect_tunnel_round_robin_and_remote_dns`: sends `CONNECT example.test:443` (and a tunnel to a local TCP echo server); asserts `200 Connection Established`, bidirectional data integrity, and `TargetAddr::Domain("example.test", 443)` forwarded to mock SOCKS5 upstream without local DNS resolution.
  - `test_http_error_mapping_503_502_504`: 0 healthy proxies → `503 Service Unavailable`; upstream `REP 0x05` → `502 Bad Gateway` (and proxy stays healthy); upstream connect timeout → `504 Gateway Timeout`.

- [ ] **Step 2: Run tests to verify failure**

  Run: `cargo test --test http_proxy`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/http_proxy.rs`**

  - Accept TCP loop with `shutdown.changed()` via `tokio::select!`, call `configure_tcp_keepalive`, serve each connection with `hyper::server::conn::http1::Builder::new().preserve_header_case(true).title_case_headers(true).serve_connection(TokioIo::new(stream), service).with_upgrades()`.
  - On `Method::CONNECT`: extract authority `(host, port)` -> `TargetAddr::from_host_port`, dial upstream via `dial_tcp_with_failover`, on success return `200 OK` and spawn `hyper::upgrade::on(req)` -> `copy_bidirectional_idle(&mut upgraded, &mut upstream_stream, cfg.idle_timeout)`.
  - On plain HTTP: extract `(host, port)` from absolute URI (or `Host` header fallback), dial upstream via `dial_tcp_with_failover` **before** forwarding the request, strip hop-by-hop headers (`Proxy-Connection`, `Proxy-Authorization`, `Proxy-Authenticate`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` as appropriate), rewrite URI to origin-form (`path_and_query`, default `/`), ensure `Host` header is set, send over upstream with `hyper::client::conn::http1` (enforcing `idle_timeout` on response wait), and return the upstream response.
  - Map `FailoverError`: `EmptyPool` → `503`, `AllAttemptsFailed { all_timed_out: true, .. }` → `504`, others → `502`.

- [ ] **Step 4: Run tests to verify pass and commit**

  Run: `cargo test --test http_proxy`
  Expected: PASS.
  Commit: `git add src/lib.rs src/http_proxy.rs tests/http_proxy.rs && git commit -m "feat: implement HTTP/HTTPS CONNECT proxy listener with per-request rotation"`

---

### Task 7: Inbound SOCKS5 Proxy Listener (`socks5_proxy.rs` — TCP `CONNECT` & `UDP ASSOCIATE`)

**Files:**
- Create: `src/socks5_proxy.rs`, `tests/socks5_proxy.rs`
- Modify: `src/lib.rs` (export `pub mod socks5_proxy;`)

**Interfaces:**
- Consumes: `crate::config::UdpPortRange`, `crate::pool::ProxyPool`, `crate::socks5_proto::*`, `crate::upstream::{dial_tcp_with_failover, dial_udp_with_failover, FailoverError}`, `crate::io_util::{configure_tcp_keepalive, copy_bidirectional_idle}`
- Produces (`socks5_proxy`):
  - `pub struct Socks5ProxyConfig { pub connect_timeout: Duration, pub idle_timeout: Option<Duration>, pub max_retries: usize, pub udp_advertise_ip: Option<IpAddr>, pub udp_port_range: Option<UdpPortRange> }`
  - `pub async fn serve_socks5_proxy(listener: TcpListener, pool: ProxyPool, cfg: Socks5ProxyConfig, shutdown: watch::Receiver<bool>) -> io::Result<()>`

- [ ] **Step 1: Write failing integration tests in `tests/socks5_proxy.rs`** *(covers Review Focus #2 & #4)*

  - `test_socks5_tcp_connect_round_robin_and_remote_dns`: 2 mock SOCKS5 upstreams + local TCP echo target; 4 SOCKS5 client requests rotate 2/2 across upstreams; domain request (`ATYP=0x03`) forwards domain intact; `CMD=0x02 (BIND)` returns `0x07`; empty pool returns `0x01`; upstream `REP=0x05` passes `0x05` straight back without evicting.
  - `test_socks5_udp_associate_relay_skips_non_udp_upstream_and_closes_on_tcp_eof`: 1 TCP-only mock upstream (`0x07`) + 1 UDP-capable mock upstream + local UDP echo target; client performs `UDP ASSOCIATE`, verifies rotator skips TCP-only upstream (leaving it healthy for TCP!), returns valid `BND.ADDR:BND.PORT`, relays a domain-addressed (`ATYP=0x03`) UDP datagram and gets the echo back; verifies dropping client's TCP control connection closes the upstream TCP control connection promptly.
  - `test_socks5_udp_drops_invalid_rsv_frag_and_spoofed_port_when_bound`: sends packet with `FRAG = 0x01`, packet with `RSV = 0x0001`, then a valid packet; asserts only the valid packet reaches target and gets echoed back; also verifies `UDP_PORT_RANGE` binds within configured range and `IDLE_TIMEOUT_SECS` tears down idle UDP sessions.

- [ ] **Step 2: Run tests to verify failure**

  Run: `cargo test --test socks5_proxy`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/socks5_proxy.rs`**

  - Greeting: verify `VER == 0x05`, require `0x00` (No Auth) in client's `METHODS` list (reply `[0x05, 0x00]`, else `[0x05, 0xFF]` and close).
  - Request header: read `VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT`.
  - `CMD = 0x01` (`CONNECT`): call `dial_tcp_with_failover`, map `FailoverError` (`EmptyPool` → `0x01`, `TargetRefused(r)` → `r`, `AllAttemptsFailed { last_rep: Some(r), .. }` → `r`, timeout → `0x04`, else `0x01`), on success reply `0x00` with `0.0.0.0:0` and pump with `copy_bidirectional_idle`.
  - `CMD = 0x02` (`BIND`): reply `0x07`.
  - `CMD = 0x03` (`UDP ASSOCIATE`):
    - Call `dial_udp_with_failover` (map `UdpNotSupported` → `0x07`).
    - Bind `client_udp` (matching `client_tcp.local_addr().is_ipv6()`, ephemeral `:0` or scanning `cfg.udp_port_range`) and `upstream_udp` (matching `assoc.relay_addr.is_ipv6()`, ephemeral `:0`).
    - Compute advertised `BND.ADDR = cfg.udp_advertise_ip.unwrap_or_else(|| client_tcp.local_addr().ip())` and `BND.PORT = client_udp.local_addr().port()`, write `0x00` reply.
    - Pin expected client IP to `client_tcp.peer_addr().ip()` (and expected client port if client sent non-zero `DST.PORT` in `UDP ASSOCIATE`, otherwise learn from first valid packet from that IP).
    - Relay loop with 65535-byte buffers in `tokio::select!`: `client_udp.recv_from` (validate peer IP, optional port, `parse_udp_datagram`, forward raw packet to `assoc.relay_addr`, reset idle timer), `upstream_udp.recv_from` (validate `src.ip() == assoc.relay_addr.ip()`, forward to pinned client addr, reset idle timer), `client_tcp.read` (EOF/err exits), `assoc.control_tcp.read` (EOF/err exits), idle timer, `shutdown.changed()`.

- [ ] **Step 4: Run tests to verify pass and commit**

  Run: `cargo test --test socks5_proxy`
  Expected: PASS.
  Commit: `git add src/lib.rs src/socks5_proxy.rs tests/socks5_proxy.rs && git commit -m "feat: implement SOCKS5 TCP CONNECT and conditional UDP ASSOCIATE listener"`

---

### Task 8: Admin Endpoint (`admin.rs`), Server Wiring (`main.rs`), Graceful Shutdown & Container Packaging

**Files:**
- Create: `src/admin.rs`, `src/main.rs`, `tests/admin_and_shutdown.rs`, `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `docker-compose.override.yml.example`, `config/proxies.txt.example`, `README.md`
- Modify: `src/lib.rs` (export `pub mod admin;` and `pub async fn run_server(...)`)

**Interfaces:**
- Consumes: `crate::config::Config`, `crate::pool::ProxyPool`, `crate::health::*`, `crate::http_proxy::*`, `crate::socks5_proxy::*`
- Produces (`admin` & `lib`):
  - `pub async fn serve_admin(listener: TcpListener, pool: ProxyPool, shutdown: watch::Receiver<bool>) -> io::Result<()>`
  - `pub async fn run_healthcheck_cli(admin_bind: Option<SocketAddr>) -> Result<(), String>` (connects to `127.0.0.1:<port>/healthz` with 3s timeout, returns `Ok(())` only on HTTP `200`)
  - `pub async fn run_server(cfg: Config, shutdown: watch::Receiver<bool>) -> io::Result<()>`

- [ ] **Step 1: Write failing integration tests in `tests/admin_and_shutdown.rs`**

  - `test_admin_healthz_status_redaction_and_healthcheck_cli`: starts `serve_admin` with 0 healthy proxies → `GET /healthz` returns `503` and `run_healthcheck_cli` returns `Err`; marks 1 authenticated proxy healthy with `exit_ip = "198.51.100.9"` and `udp_supported = Some(true)` → `GET /healthz` returns `200`, `run_healthcheck_cli` returns `Ok(())`, `GET /status` JSON shows `total=1, healthy=1, unhealthy=0`, `exit_ip="198.51.100.9"`, `udp_supported=true`, and contains neither username nor password; `GET /unknown` returns `404`.
  - `test_run_server_starts_serves_and_shuts_down_cleanly`: starts full `run_server` on ephemeral `:0` ports with a temp proxy file pointing to a mock SOCKS5 upstream, waits for `/healthz` == `200`, sends a proxy request, triggers `shutdown_tx.send(true)`, and asserts `run_server` exits cleanly within 5s.

- [ ] **Step 2: Run tests to verify failure**

  Run: `cargo test --test admin_and_shutdown`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/admin.rs`, `src/lib.rs::run_server`, and `src/main.rs`**

  - `admin.rs`: lightweight `hyper` HTTP/1.1 server serving `GET /healthz` (`200` if `pool.healthy_count() > 0` else `503`), `GET /status` (`200` `application/json` of `pool.status_snapshot()`), `404` otherwise; `run_healthcheck_cli` opens raw TCP or `hyper` HTTP/1.1 `GET /healthz` to `127.0.0.1:<port>` (or `[::1]` if IPv6) with 3s timeout.
  - `main.rs`: if `std::env::args().nth(1).as_deref() == Some("healthcheck")`, parse `ADMIN_BIND` (default `0.0.0.0:9090`), run `run_healthcheck_cli`, exit `0` on `Ok` or `1` on `Err`. Otherwise initialize `tracing_subscriber` with `RUST_LOG` (default `info`), load `Config::from_env()`, install `SIGINT` + `SIGTERM` handler feeding `watch::Sender<bool>`, run `run_server`, and wait up to 5s drain for spawned tasks on shutdown.

- [ ] **Step 4: Add container & cross-project networking files**

  - `Dockerfile`: multi-stage `rust:1-slim-bookworm` builder (`cargo build --release`) -> `debian:bookworm-slim` runtime with non-root user (`rotator`), binary at `/usr/local/bin/proxy-rotator`, `EXPOSE 8080 1080 9090`, `HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 CMD ["/usr/local/bin/proxy-rotator", "healthcheck"]`, `ENTRYPOINT ["/usr/local/bin/proxy-rotator"]`.
  - `.dockerignore`: ignore `target/`, `.git/`, `docs/`, `config/proxies.txt`, `docker-compose.override.yml`.
  - `docker-compose.yml`: service `proxy-rotator`, `container_name: proxy-rotator`, `restart: unless-stopped`, mounts `./config:/config:ro`, attaches to external `proxy-net` with `aliases: [proxy-rotator]`, sets default env vars (NO `ports:` exposed to host!).
  - `docker-compose.override.yml.example`: binds `127.0.0.1:8080:8080`, `127.0.0.1:1080:1080`, `127.0.0.1:9090:9090` + commented example for host UDP testing (`UDP_ADVERTISE_IP=127.0.0.1`, `UDP_PORT_RANGE=30000-30100`, `127.0.0.1:30000-30100:30000-30100/udp`).
  - `config/proxies.txt.example`: commented examples of all 4 supported proxy formats.
  - `README.md`: quickstart (`docker network create proxy-net`, copy `proxies.txt.example`, `docker compose up -d`), cross-project compose snippet, env var reference, `/status` & `/healthz` usage, and UDP notes.

- [ ] **Step 5: Run full verification suite & commit**

  Run: `cargo test` and `cargo build --release` and `cargo clippy --all-targets -- -D warnings`
  Expected: All unit & integration tests PASS, release binary compiles cleanly with zero clippy warnings.
  Commit: `git add src/ tests/ Dockerfile .dockerignore docker-compose.yml docker-compose.override.yml.example config/ README.md && git commit -m "feat: add admin endpoint, graceful shutdown, and container packaging"`
