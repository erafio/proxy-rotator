# proxy-rotator

A lightweight, containerized round-robin HTTP/HTTPS and SOCKS5 proxy rotator written in Rust (`tokio` + `rustls`, zero OpenSSL dependency).

- **HTTP/HTTPS Proxy (`:8080`)**: Per-request round-robin rotation for plain HTTP requests and TCP tunneling for `CONNECT` (HTTPS), stripping hop-by-hop headers.
- **SOCKS5 Proxy (`:1080`)**: RFC 1928 `CONNECT` (IPv4, IPv6, and remote-DNS `ATYP=0x03`) plus conditional `UDP ASSOCIATE` with automatic per-proxy capability discovery and failover.
- **Admin Endpoint (`:9090`)**: `GET /healthz` readiness probe, credential-redacted `GET /status` JSON summary, and built-in `proxy-rotator healthcheck` CLI for container `HEALTHCHECK`.
- **Active Health Checks & Hot Reload**: Periodically probes all configured upstream SOCKS5 proxies (via `HEALTH_CHECK_URL`, default `https://api64.ipify.org?format=json`) and hot-reloads `PROXY_FILE` without dropping healthy proxy state.

## Quickstart

1. Create the shared external Docker network once on your host:

   ```bash
   docker network create proxy-net
   ```

2. Create `config/proxies.txt` from the example template and add your upstream SOCKS5 proxies:

   ```bash
   cp config/proxies.txt.example config/proxies.txt
   ```

3. Build and start the container:

   ```bash
   docker compose up -d --build
   ```

4. Check container health and logs:

   ```bash
   docker compose ps
   docker compose logs -f proxy-rotator
   ```

> **Note:** `docker-compose.yml` mounts the `./config` directory (`./config:/config:ro`) rather than a single file so atomic editor saves on the host do not break bind-mount inodes during hot-reload.

## Connecting Other Projects via `proxy-net`

By default, `docker-compose.yml` publishes **no** ports to the host so the proxy is only reachable by containers attached to `proxy-net`.

In any other `docker-compose.yml` stack on the same host, attach the client service to the external `proxy-net` network and point standard proxy environment variables at `proxy-rotator`:

```yaml
services:
  worker:
    image: your-app
    environment:
      HTTP_PROXY: http://proxy-rotator:8080
      HTTPS_PROXY: http://proxy-rotator:8080
      ALL_PROXY: socks5h://proxy-rotator:1080
    networks:
      - default
      - proxy-net

networks:
  proxy-net:
    external: true
```

Use `socks5h://` (or HTTP proxy) so domain names are passed to `proxy-rotator` and forwarded as `ATYP=0x03` to upstream SOCKS5 proxies without local DNS leaks.

## Local Host Testing (`docker-compose.override.yml`)

To test from your local machine without exposing ports to your LAN, copy the override template:

```bash
cp docker-compose.override.yml.example docker-compose.override.yml
docker compose up -d
```

This binds `127.0.0.1:8080`, `127.0.0.1:1080`, and `127.0.0.1:9090` on loopback only:

```bash
curl -fsS http://127.0.0.1:9090/healthz
curl -fsS http://127.0.0.1:9090/status | jq .
curl -x http://127.0.0.1:8080 https://api64.ipify.org?format=json
curl --socks5-hostname 127.0.0.1:1080 https://api64.ipify.org?format=json
```

If you need to test SOCKS5 `UDP ASSOCIATE` from the host through Docker NAT, uncomment the UDP port range and `UDP_ADVERTISE_IP=127.0.0.1` / `UDP_PORT_RANGE=30000-30100` lines in `docker-compose.override.yml`.

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `HTTP_BIND` | `0.0.0.0:8080` | Listen address for HTTP/HTTPS proxy (`CONNECT` + plain HTTP) |
| `SOCKS5_BIND` | `0.0.0.0:1080` | Listen address for SOCKS5 proxy (`CONNECT` + `UDP ASSOCIATE`) |
| `ADMIN_BIND` | `0.0.0.0:9090` | Listen address for `/healthz` and `/status` (set empty `""` to disable) |
| `UDP_ADVERTISE_IP` | *(empty = TCP local IP)* | Override `BND.ADDR` returned in SOCKS5 `UDP ASSOCIATE` replies |
| `UDP_PORT_RANGE` | *(empty = ephemeral port `0`)* | Optional inclusive UDP relay port range `start-end` (e.g. `30000-30100`) |
| `PROXY_FILE` | `/config/proxies.txt` | Path to upstream SOCKS5 proxy list |
| `HEALTH_CHECK_URL` | `https://api64.ipify.org?format=json` | Target URL for active background health probes |
| `HEALTH_CHECK_INTERVAL_SECS` | `30` | Interval between full pool health-check sweeps (seconds) |
| `HEALTH_CHECK_TIMEOUT_SECS` | `10` | Per-proxy probe timeout (seconds) |
| `HEALTH_CHECK_CONCURRENCY` | `16` | Maximum concurrent health probes |
| `CONNECT_TIMEOUT_SECS` | `10` | Upstream TCP connect + SOCKS5 handshake timeout (seconds) |
| `IDLE_TIMEOUT_SECS` | `300` | Inactivity timeout for open TCP/UDP tunnels in seconds (`0` disables) |
| `MAX_RETRIES` | `3` | Maximum failover attempts across healthy upstreams per request |
| `RELOAD_POLL_INTERVAL_SECS` | `5` | Poll interval for hot-reloading `PROXY_FILE` (seconds) |
| `RUST_LOG` | `info` | `tracing` log filter (`error`, `warn`, `info`, `debug`, etc.) |

## Admin Endpoints & Container Healthcheck

- **`GET /healthz`**:
  - Returns `200 OK` when at least 1 upstream proxy is healthy.
  - Returns `503 Service Unavailable` when 0 upstream proxies are healthy.
- **`GET /status`**:
  - Returns `200 OK` with `application/json` pool summary. Upstream credentials (`username` / `password`) are always redacted:
    ```json
    {
      "total": 2,
      "healthy": 1,
      "unhealthy": 1,
      "proxies": [
        {
          "endpoint": "192.0.2.10:1080",
          "healthy": true,
          "exit_ip": "198.51.100.9",
          "udp_supported": true,
          "last_check_ms": 142,
          "last_error": null
        }
      ]
    }
    ```
- **`proxy-rotator healthcheck`**:
  - Used by the Dockerfile `HEALTHCHECK` without requiring `curl` or `wget` in the minimal runtime image.
  - Reads `ADMIN_BIND` (default `0.0.0.0:9090`), connects to loopback `/healthz` with a 3-second timeout, and exits `0` only on HTTP `200`.
  - If you disable the admin endpoint (`ADMIN_BIND=""`), disable the Compose healthcheck accordingly.

## SOCKS5 `UDP ASSOCIATE` Behavior

- Container-to-container UDP over `proxy-net` works directly with default ephemeral ports (`UDP_PORT_RANGE=""` and `UDP_ADVERTISE_IP=""`).
- Each pool entry tracks `udp_supported` (`null` until tested, `true` on `UDP ASSOCIATE` success, `false` if upstream replies `0x07` Command Not Supported or `0x02` Ruleset Denied).
- Upstreams marked `udp_supported: false` remain healthy for HTTP and SOCKS5 TCP `CONNECT`, while UDP requests skip them and automatically scan remaining healthy candidates.
- When an unhealthy proxy recovers in a subsequent health check, `udp_supported` resets to `null` so it is re-evaluated on the next UDP request.
- UDP relay sessions enforce TCP-peer IP pinning, drop fragmented (`FRAG != 0`) or malformed packets, forward domain targets (`ATYP=0x03`) untouched, and close immediately when either TCP control connection closes, `IDLE_TIMEOUT_SECS` expires, or graceful shutdown begins.
