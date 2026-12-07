# Integrating `proxy-rotator` with BaaRai/ARTEX `v0.7.1` (`ARTEX_SANDBOX=required`)

This directory provides a non-invasive patch and Docker Compose overlay for [`BaaRai/ARTEX` `v0.7.1`](https://github.com/BaaRai/ARTEX/tree/v0.7.1) so that **both**:

1. The main `artex` container (Global Proxy / MITM `:8788`, WebFetch, Browser MCP, LLM Proxy, Web Search), and
2. Disposable sandboxed `artex-worker-*` containers (with `ARTEX_SANDBOX=required`)

route outbound target traffic through `proxy-rotator` over `proxy-net`.

## How the Sandbox Patch Works

In ARTEX `v0.7.1`, every `artex-worker-<taskID>` container sits on an internal-only Docker network (`artex-task-<taskID>`) and must send all TCP/HTTP/SOCKS5 traffic through `artex-egress-<taskID>`.

`egress-upstream-proxy.patch` adds an optional `ARTEX_EGRESS_UPSTREAM_PROXY` setting (`socks5://`, `socks5h://`, or `http://`) to `artex-runner` and `artex-egress-proxy`:
- `EgressPolicy.ResolveAndCheck` still runs **first** (domain/CIDR allowlist, private/IMDS IP blocking, and audit logging in `egress.jsonl` stay 100% intact).
- Once approved, `policy.Dialer` (`sandbox/upstream_dialer.go`) dials the pinned target IP:port through `proxy-rotator` (`socks5://proxy-rotator:1080` by default) instead of dialing directly from the host.
- Keeping `ARTEX_EGRESS_NET: proxy-net` inside `docker-compose.proxy-rotator.yml` (rather than `.env`) attaches each `artex-egress-*` container to the shared external `proxy-net` without colliding with ARTEX's base `egress-net` bridge definition.

---

## Setup Steps

### 1. Start `proxy-rotator` on `proxy-net`

From the `proxy-rotator` repository:

```bash
docker network create proxy-net
cp config/proxies.txt.example config/proxies.txt
# Edit config/proxies.txt with your upstream SOCKS5 proxies
docker compose up -d --build
```

### 2. Patch your ARTEX `v0.7.1` checkout and copy the overlay

Assuming `ARTEX` (`v0.7.1`) and `proxy-rotator` sit side by side (adjust paths as needed):

```bash
cd /path/to/ARTEX
git checkout v0.7.1
git apply /path/to/proxy-rotator/integrations/artex-v0.7.1/egress-upstream-proxy.patch
cp /path/to/proxy-rotator/integrations/artex-v0.7.1/docker-compose.proxy-rotator.yml .
```

*(Optional if Go is installed locally: `go test ./sandbox/...` runs the new `upstream_dialer_test.go` unit tests.)*

### 3. Build the patched `artex-runner` and `artex-egress-proxy` images

- **Standard checkout (`docker-compose.yml`):**
  ```bash
  docker compose -f docker-compose.yml -f docker-compose.proxy-rotator.yml build artex artex-runner
  docker compose -f docker-compose.yml -f docker-compose.proxy-rotator.yml --profile build-only build artex-worker artex-egress-proxy
  ```
- **Or GHCR panel/worker + locally built patched runner/egress-proxy (`docker-compose.ghcr.yml`):**
  ```bash
  docker compose -f docker-compose.ghcr.yml -f docker-compose.proxy-rotator.yml pull artex
  docker compose -f docker-compose.ghcr.yml -f docker-compose.proxy-rotator.yml --profile build-only pull artex-worker
  docker compose -f docker-compose.ghcr.yml -f docker-compose.proxy-rotator.yml build artex-runner
  docker compose -f docker-compose.ghcr.yml -f docker-compose.proxy-rotator.yml --profile build-only build artex-egress-proxy
  ```

### 4. Recreate stale task containers (if any) and start ARTEX

If ARTEX already created task containers before you applied the patch, remove them so `artex-runner` recreates them on `proxy-net` with `ARTEX_EGRESS_UPSTREAM_PROXY`:

```bash
stale=$(docker ps -aq --filter label=artex.managed_by=artex-runner)
[ -n "$stale" ] && docker rm -f $stale

# Using docker-compose.yml (or replace with docker-compose.ghcr.yml):
docker compose -f docker-compose.yml -f docker-compose.proxy-rotator.yml up -d
```

### 5. Configure ARTEX Panel-Side Proxies (Global / LLM / Search)

1. Open the ARTEX Web UI → **System → Settings → Global Proxy** and set:
   - `http://proxy-rotator:8080` or `socks5://proxy-rotator:1080`
   - *(Do **not** enter `socks5h://` here — ARTEX v0.7.1's `ValidateProxyURL` accepts only `http://`, `https://`, and `socks5://`; `proxy-rotator` still forwards domains remotely via `ATYP=0x03`.)*
2. *(Optional)* In ARTEX's `.env`, route LLM API calls through the rotator as well:
   ```env
   ARTEX_LLM_PROXY=http://proxy-rotator:8080
   ```

---

## Verification

1. **Verify `proxy-rotator` is healthy from inside `artex`:**
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.proxy-rotator.yml exec artex \
     curl -s http://proxy-rotator:9090/status
   ```
2. **Run a task inside ARTEX (`ARTEX_SANDBOX=required`)** with target scope allowing `api64.ipify.org`, and run `curl -s https://api64.ipify.org?format=json` from an agent/worker — repeated calls should return rotating exit IPs from your `proxies.txt` pool.
3. **Check `artex-egress-*` logs** to confirm upstream wiring (credentials are automatically redacted):
   ```bash
   docker logs "$(docker ps -qf label=artex.component=egress-proxy | head -n1)" | head -n 5
   # Expect: [egress-proxy] task=... http=:3128 socks5=:1080 upstream=socks5://proxy-rotator:1080 ...
   ```
