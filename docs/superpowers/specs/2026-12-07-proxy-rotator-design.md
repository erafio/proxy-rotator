# Thiết kế: Rust Proxy Rotator (HTTP & SOCKS5)

## 1. Mục đích & Lý do (Intent & Why)
Xây dựng một dịch vụ **proxy rotator viết bằng Rust**, chạy độc lập trong container, dùng để **load-balance outbound traffic theo kiểu round-robin** qua một danh sách upstream SOCKS5 proxy đọc từ file. Các container thuộc những project khác nhau (khác `docker-compose` stack) chỉ cần trỏ proxy URI (HTTP hoặc SOCKS5) vào dịch vụ này là dùng chung được pool proxy mà không phải tự cài logic xoay proxy hay quản lý danh sách proxy riêng ở từng project.

---

## 2. Mục tiêu, Không nằm trong phạm vi & Phản mục tiêu

### Goals (Mục tiêu)
- Nhận traffic từ các container khác qua đồng thời 2 giao thức chuẩn: **HTTP/HTTPS proxy** và **SOCKS5 proxy** (hỗ trợ cả TCP `CONNECT` và `UDP ASSOCIATE` nếu upstream SOCKS5 đích hỗ trợ).
- Đọc danh sách upstream SOCKS5 proxy từ file (hỗ trợ cả có auth và không auth) và chia tải đều theo **round-robin**.
- **Active health-check** nền tới `https://api64.ipify.org?format=json` để tự động loại proxy chết khỏi vòng xoay và đưa lại vào vòng khi proxy sống lại.
- Tự động **hot-reload** khi file danh sách proxy thay đổi mà không cần restart container.
- Đóng gói gọn nhẹ bằng container và cho phép mọi container từ các project khác kết nối an toàn qua URI.

### Non-Goals (Không làm ở bản này)
- **Không** hỗ trợ SOCKS5 `BIND` (`CMD = 0x02`) hay lắp ghép gói phân mảnh SOCKS5 UDP (`FRAG != 0x00`).
- **Không** giải mã / MITM HTTPS (HTTPS qua cổng HTTP đi bằng tunnel `CONNECT` thuần).
- **Không** hỗ trợ sticky session / phân bổ theo trọng số / geo-routing (chỉ round-robin).
- **Không** hỗ trợ upstream HTTP/HTTPS proxy (upstream chỉ là SOCKS5).
- **Không** có giao diện web dashboard hay database lưu lịch sử request.
- **Không** bật xác thực (auth) ở đầu vào rotator trong v1 (dựa vào mạng Docker nội bộ riêng tư).

### Anti-Goals (Những lỗi khiến sản phẩm bị coi là thất bại dù "chạy được")
- **Lộ open proxy ra mạng host/LAN:** Không được mặc định publish port ra `0.0.0.0` trên host.
- **Crash-loop khi file proxy rỗng hoặc toàn bộ proxy chết:** Dịch vụ vẫn phải chạy sống, trả lỗi rõ ràng cho client và tự hồi phục khi có proxy sống trở lại.
- **Lộ mật khẩu upstream proxy trong log hoặc endpoint trạng thái:** Mọi credential `user:pass` phải luôn bị ẩn/che (redact).
- **Rò rỉ DNS ở máy chủ rotator:** Khi client gửi domain (cả TCP lẫn UDP), phải chuyển nguyên domain đó cho upstream SOCKS5 tự phân giải (`ATYP=0x03`), không phân giải cục bộ trước rồi mới gửi IP.
- **Tắc/treo hoặc rò rỉ kết nối/UDP socket vì proxy chậm/đứng hình:** Phải có timeout rõ ràng cho connect/handshake/health-check, giới hạn concurrency cho health-check, TCP keepalive, idle timeout cho cả tunnel TCP và phiên UDP, và đóng ngay phiên UDP khi kênh TCP điều khiển đóng.
- **Một đích lỗi hoặc proxy không hỗ trợ UDP làm sập pool chung:** Lỗi NXDOMAIN/port đóng từ đích không được đánh dấu chết hàng loạt proxy healthy; proxy không hỗ trợ UDP (`0x07`) vẫn phải tiếp tục phục vụ bình thường cho TCP/HTTP.

---

## 3. Ràng buộc (Constraints)
- **Ngôn ngữ & Runtime:** Rust (async, `tokio`), dùng TLS thuần Rust (`rustls`) để tránh phụ thuộc thư viện OpenSSL hệ thống và giữ container image nhỏ.
- **Môi trường chạy:** Container hóa chuẩn OCI (Dockerfile multi-stage + Docker Compose v2), chạy với user non-root.
- **Vị trí tạo project** *(mặc định do chưa có active workspace)*: `/Users/dd/.gemini/antigravity/scratch/proxy-rotator` (sẽ lưu kèm bản thiết kế này vào `docs/superpowers/specs/2026-12-07-proxy-rotator-design.md` khi khởi tạo repo).

---

## 4. Các hướng kiến trúc đã cân nhắc (Approaches)

| Hướng | Mô tả ngắn | Đánh đổi |
|---|---|---|
| **Hướng 1 (Đã chọn)** | **2 cổng riêng (`:8080` HTTP, `:1080` SOCKS5) + Shared external Docker network (`proxy-net`)** | Tách biệt rõ 2 giao thức, đúng quy ước port chuẩn, dễ tách log/metrics; an toàn vì không mở port ra host/LAN và chạy nhất quán trên Linux/macOS. Các project khác chỉ cần khai báo thêm 3 dòng `external` network trong compose. |
| **Hướng 2** | **1 cổng gộp duy nhất (peek byte đầu `0x05` để phân biệt SOCKS5/HTTP) + Shared external Docker network** | Client chỉ cần nhớ 1 port cho cả hai giao thức; nhưng khó phân tách log/quan sát theo giao thức hơn và lệch quy ước port chuẩn. |
| **Hướng 3** | **2 cổng riêng (`:8080`, `:1080`) + Publish ra host (`host.docker.internal`)** | Project khác không cần sửa `networks:` trong compose; nhưng trên Linux hay vướng `extra_hosts`/firewall và có rủi ro lộ open proxy ra LAN nếu không bật auth. |

**Lựa chọn của bạn:** **Hướng 1** — ưu tiên tách bạch giao thức, an toàn mạng nội bộ giữa các container và ổn định đa nền tảng.

---

## 5. Chi tiết thiết kế

> **Phân định nguồn quyết định:** Các mục gắn *(Bạn chốt)* là yêu cầu trực tiếp từ bạn; các mục gắn *(Mình đề xuất)* là quyết định mặc định mình chọn sẵn để builder không phải đoán — bạn có thể đổi bất kỳ mục nào trước khi duyệt.

### 5.1. Cổng đầu vào & Giao thức
- **HTTP Proxy Listener (`HTTP_BIND`, mặc định `0.0.0.0:8080`)** *(Bạn chốt hướng 1 + mình đề xuất)*:
  - **HTTPS (`CONNECT host:port`):** Mở tunnel TCP 2 chiều qua một upstream SOCKS5 chọn từ pool. Trả `HTTP/1.1 200 Connection Established\r\n\r\n` sau khi nối upstream thành công rồi chuyển tiếp dữ liệu 2 chiều.
  - **Plain HTTP (`GET/POST/... http://host[:port]/path HTTP/1.1`):**
    - Xoay proxy **theo từng HTTP request** (kể cả khi client dùng HTTP keep-alive tới rotator) *(Mình đề xuất)*.
    - Viết lại request-target từ absolute-form (`http://example.com/a?b=1`) về origin-form (`/a?b=1`), đảm bảo header `Host` đúng, loại bỏ các hop-by-hop proxy header (`Proxy-Connection`, `Proxy-Authorization`, `Keep-Alive` phía upstream), rồi gửi qua kết nối upstream SOCKS5 mới chọn từ pool.
    - Retry chỉ diễn ra **trước khi gửi byte nào của HTTP request** sang upstream (tức chỉ ở bước thiết lập kết nối/SOCKS5 handshake), nên an toàn kể cả với `POST`/`PUT`.
  - Mã lỗi HTTP trả về client:
    - Pool không có proxy nào healthy: `503 Service Unavailable`.
    - Lỗi kết nối / từ chối từ upstream sau khi xử lý retry: `502 Bad Gateway` (hoặc `504 Gateway Timeout` nếu tất cả lần thử đều timeout).
- **SOCKS5 Proxy Listener (`SOCKS5_BIND`, mặc định `0.0.0.0:1080`)** *(Bạn chốt hướng 1 + UDP nếu upstream hỗ trợ + mình đề xuất)*:
  - Hỗ trợ SOCKS5 (RFC 1928) với phương thức `0x00` (No Authentication) cho 2 lệnh:
    - **`0x01` (`CONNECT` — TCP):** hỗ trợ IPv4 (`0x01`), Domain (`0x03`), IPv6 (`0x04`).
    - **`0x03` (`UDP ASSOCIATE` — UDP):** hỗ trợ chuyển tiếp UDP theo RFC 1928 Section 7 khi upstream SOCKS5 hỗ trợ (chi tiết ở mục 5.2).
  - Lệnh không hỗ trợ (`0x02` `BIND`) trả `0x07` (Command not supported).
  - Pool không có proxy nào healthy: trả `0x01` (General SOCKS server failure).
- **Chuyển tiếp DNS qua upstream** *(Mình đề xuất)*:
  - Khi giao tiếp với upstream SOCKS5 (cả TCP `CONNECT` lẫn header UDP datagram), luôn giữ nguyên domain (`ATYP=0x03`, tương đương `socks5h://`) nếu client đưa domain; chỉ gửi IP (`0x01`/`0x04`) khi client kết nối trực tiếp tới IP.

### 5.2. Cơ chế SOCKS5 `UDP ASSOCIATE` *(Bạn chốt hỗ trợ UDP nếu upstream hỗ trợ + mình đề xuất chi tiết)*
- **Nhận diện & chọn upstream hỗ trợ UDP:**
  - Mỗi proxy trong pool có thêm trạng thái `udp_supported: Option<bool>` (mặc định `None` = chưa biết; được reset về `None` khi proxy chuyển từ `unhealthy` sang `healthy` hoặc mới load từ file).
  - Khi client gửi `UDP ASSOCIATE`:
    - Chọn round-robin trong tập proxy đang `healthy` có `udp_supported != Some(false)`.
    - Mở kết nối TCP điều khiển tới upstream SOCKS5, xác thực (nếu có), gửi `CMD = 0x03 (UDP ASSOCIATE)` với `0.0.0.0:0`.
    - Nếu upstream trả `REP = 0x00`: đánh dấu `udp_supported = Some(true)` và thiết lập relay UDP.
    - Nếu upstream trả `REP = 0x07` (Command not supported) hoặc `0x02` (Ruleset denied): đánh dấu `udp_supported = Some(false)` (**không** đánh dấu `unhealthy` — proxy vẫn phục vụ TCP/HTTP bình thường!), đóng TCP tới upstream đó và **tự động nhảy sang proxy healthy kế tiếp chưa bị loại UDP** (quét qua các ứng viên còn lại trong snapshot, không tính vào hạn mức lỗi `MAX_RETRIES`, để ngay request UDP đầu tiên vẫn tìm được upstream hỗ trợ UDP nếu có trong danh sách).
    - Nếu toàn bộ proxy healthy đều không hỗ trợ UDP: trả `0x07` (Command not supported) về cho client.
    - Nếu lỗi tầng proxy (TCP connect/auth/EOF/timeout): áp dụng đúng cơ chế đánh dấu `unhealthy` + retry tối đa `MAX_RETRIES` như mục 5.3.
- **Xử lý địa chỉ relay & gói tin UDP (RFC 1928 Section 7):**
  - **Phía upstream:** Nếu upstream trả `BND.ADDR` là địa chỉ unspecified (`0.0.0.0` hoặc `::`), thay IP bằng IP thực của kết nối TCP tới upstream (`peer_addr().ip()`) kết hợp với `BND.PORT` (chuẩn thực tế của đa số SOCKS5 server).
  - **Phía client:** Rotator bind một UDP socket cục bộ (cùng họ địa chỉ IPv4/IPv6 với TCP listener, mặc định port ephemeral `0`, hoặc chọn port trống trong `UDP_PORT_RANGE` nếu được cấu hình). Trả cho client `BND.ADDR` là IP nội bộ của kết nối TCP (`client_tcp.local_addr().ip()`, tức IP container trên `proxy-net`, có thể ghi đè qua `UDP_ADVERTISE_IP`) và `BND.PORT` là port UDP vừa bind.
  - **Xác thực nguồn & chuyển tiếp:**
    - Chỉ chấp nhận gói UDP gửi từ đúng IP của kênh TCP điều khiển phía client (nếu client truyền sẵn `DST.ADDR`/`DST.PORT` khác 0 trong lệnh `UDP ASSOCIATE` thì ràng buộc theo đó; ngược lại ghi nhớ port nguồn của client từ gói hợp lệ đầu tiên).
    - Bỏ qua (drop) các gói có `RSV != 0x0000` hoặc `FRAG != 0x00` (không hỗ trợ phân mảnh).
    - Buffer nhận/gửi cỡ 65535 byte để không cắt cụt gói UDP lớn (DNS/QUIC).
    - Chuyển tiếp nguyên gói SOCKS5 UDP (header + payload, giữ nguyên `ATYP=0x03` nếu là domain) 2 chiều giữa `client_udp` và `upstream_udp`.
  - **Vòng đời phiên UDP:** Phiên UDP kết thúc ngay lập tức và giải phóng toàn bộ socket khi **một trong các sự kiện sau xảy ra**:
    1. Kênh TCP điều khiển giữa client và rotator đóng (EOF/lỗi).
    2. Kênh TCP điều khiển giữa rotator và upstream đóng (EOF/lỗi).
    3. Hết `IDLE_TIMEOUT_SECS` mà không có gói UDP nào truyền qua lại (nếu `IDLE_TIMEOUT_SECS > 0`).
    4. Nhận tín hiệu graceful shutdown.

### 5.3. Pool Proxy, Round-Robin & Phân loại lỗi Failover
- **Shared Pool (`ProxyPool`)** *(Bạn chốt round-robin + mình đề xuất)*:
  - Cả HTTP listener và SOCKS5 listener dùng chung **một** `ProxyPool` và **một** bộ đếm `AtomicUsize` toàn cục để phân tải đều qua toàn bộ tập proxy đang `healthy`.
  - Mỗi lần chọn proxy: lấy snapshot danh sách ứng viên healthy hiện tại, tính `index = counter.fetch_add(1, Relaxed) % candidates.len()`.
- **Phân loại lỗi ở bước thiết lập kết nối upstream (Mid-interval failover)** *(Mình đề xuất)*:
  Để tránh việc một client gọi sai đích (NXDOMAIN / port đóng) làm loại oan hàng loạt proxy healthy khỏi pool chung, lỗi ở giai đoạn mở kết nối/SOCKS5 `CONNECT` được chia làm 3 nhóm rõ ràng:
  1. **Lỗi tầng Proxy** *(TCP connect lỗi/timeout tới host của upstream proxy, lỗi greeting/auth RFC 1929, EOF bất ngờ hoặc frame SOCKS5 sai định dạng)*:
     - **Đánh dấu ngay `unhealthy`** + **retry** sang proxy healthy kế tiếp trong vòng (tối đa `min(healthy_count, MAX_RETRIES)`, mỗi lần không lặp lại proxy vừa thử).
     - Nếu hết lượt retry: trả `502`/`504` (HTTP) hoặc `0x01` (SOCKS5).
  2. **Lỗi rõ ràng từ Đích / Policy** *(upstream proxy sống, auth xong và trả mã RFC 1928 rõ ràng: `0x05` Connection refused, `0x02` Ruleset denied, `0x06` TTL expired, `0x08` Address type not supported)*:
     - **Không đánh dấu unhealthy, không retry** — trả thẳng lỗi về cho client (SOCKS5 giữ nguyên mã `REP` từ upstream; HTTP trả `502 Bad Gateway`). *(Riêng với `UDP ASSOCIATE`, mã `0x07`/`0x02` xử lý theo mục 5.2 ở trên.)*
  3. **Lỗi mơ hồ ở bước `CONNECT`** *(upstream proxy auth xong nhưng trả `0x01` General failure / `0x03` Network unreachable / `0x04` Host unreachable, hoặc timeout khi chờ phản hồi `CONNECT`)*:
     - **Không đánh dấu unhealthy ngay** (để vòng active health-check tới `api64.ipify.org` làm nguồn quyết định khách quan xem exit node có thật sự hỏng không, tránh dính bẫy NXDOMAIN làm sập pool chung), nhưng **có retry** sang proxy healthy kế tiếp (tối đa `min(healthy_count, MAX_RETRIES)`).
     - Nếu tất cả lượt retry đều thất bại: trả `502`/`504` (HTTP) hoặc mã `REP` cuối cùng / `0x04` khi timeout (SOCKS5).
  - Khi tunnel đã mở xong (hoặc đã bắt đầu truyền dữ liệu ứng dụng) thì không retry giữa chừng.
- **Timeout sau khi mở kết nối (Post-handshake)** *(Mình đề xuất)*:
  - Bật TCP keepalive ở cả socket phía client và socket phía upstream.
  - Áp dụng **idle timeout** có thể cấu hình qua `IDLE_TIMEOUT_SECS` (mặc định `300` giây = 5 phút; đặt `0` để tắt hoàn toàn nếu chạy stream dài không có dữ liệu qua lại): reset timer mỗi khi có dữ liệu truyền theo bất kỳ chiều nào (áp dụng cho cả tunnel TCP và phiên UDP).

### 5.4. Active Health-Check
- **Cơ chế** *(Bạn chốt `https://api64.ipify.org?format=json` + mình đề xuất)*:
  - Worker nền định kỳ chạy mỗi `HEALTH_CHECK_INTERVAL_SECS` (mặc định `30`s) kiểm tra toàn bộ proxy hiện có trong file (cả proxy đang sống lẫn đang chết để tự hồi phục).
  - Mỗi lần probe thực hiện một request **HTTPS `GET`** tới `HEALTH_CHECK_URL` (mặc định `https://api64.ipify.org?format=json`) đi qua chính upstream SOCKS5 đó (hỗ trợ cả có `user:pass` lẫn không auth, phân giải DNS qua proxy).
  - **Tiêu chí khỏe:**
    - Hoàn tất trong `HEALTH_CHECK_TIMEOUT_SECS` (mặc định `10`s) và nhận HTTP status `2xx`.
    - Khi response là JSON (hoặc URL chứa `format=json` như mặc định `api64.ipify.org?format=json`), kiểm tra thêm body parse được JSON dạng `{"ip": "<địa chỉ IPv4 hoặc IPv6 hợp lệ>"}` và lưu lại `exit_ip` để hiển thị trên `/status`. Nếu người dùng đổi `HEALTH_CHECK_URL` sang endpoint không trả JSON thì chỉ cần HTTP `2xx`.
  - **Giới hạn đồng thời:** Chạy song song nhưng giới hạn bằng semaphore `HEALTH_CHECK_CONCURRENCY` (mặc định `16`) để không làm nổ file descriptor nếu danh sách lớn.
  - **Cập nhật tức thì theo từng proxy:** Ngay khi probe của từng proxy hoàn tất, cập nhật trạng thái của proxy đó vào pool luôn (không chờ cả mẻ probe xong hết mới cập nhật).
- **Khởi động (Startup)** *(Mình đề xuất)*:
  - Khi khởi động: load `PROXY_FILE`, mở ngay các listener (`:8080`, `:1080`, `:9090`) và chạy lượt health-check đầu tiên ngay lập tức ở nền. Nhờ cập nhật từng proxy tức thì, chỉ sau vài trăm mili-giây khi proxy khỏe đầu tiên phản hồi là traffic đã đi được ngay (không bị nghẽn chờ các proxy chết timeout).
  - Nếu file rỗng hoặc chưa có proxy nào sống, server **vẫn chạy**, ghi log cảnh báo rõ ràng, trả `503`/`0x01` cho client và tiếp tục chu kỳ check/watch file bình thường.

### 5.5. Định dạng File Proxy & Hot-Reload
- **Định dạng file (`PROXY_FILE`, mặc định `/config/proxies.txt`)** *(Mình đề xuất)*:
  - Mỗi dòng 1 upstream SOCKS5 proxy; bỏ qua dòng trống và dòng comment bắt đầu bằng `#`.
  - Hỗ trợ các định dạng phổ biến:
    - `socks5://host:port` hoặc `socks5h://host:port`
    - `socks5://user:pass@host:port` hoặc `socks5h://user:pass@host:port`
    - `host:port`
    - `host:port:user:pass`
  - Tự động loại trùng lặp (deduplicate) theo `(host, port, username, password)` nhưng giữ nguyên thứ tự gốc.
  - Dòng sai cú pháp: log cảnh báo kèm số dòng (tuyệt đối không in nội dung dòng chứa password) và bỏ qua dòng đó.
- **Hot-Reload an toàn với Docker volume** *(Mình đề xuất)*:
  - Khuyến nghị mount **thư mục chứa file** (`./config:/config:ro`) thay vì mount trực tiếp 1 file đơn lẻ (vì atomic-save trên host dễ làm vỡ inode bind-mount).
  - Poll định kỳ theo mtime + hash nội dung mỗi `RELOAD_POLL_INTERVAL_SECS` (mặc định `5`s) — có thể kết hợp thêm file watcher — để đảm bảo hoạt động ổn định trên cả Linux lẫn Docker Desktop macOS (VirtioFS).
  - Khi file đổi:
    - Nếu đọc file thất bại tạm thời (I/O error): giữ nguyên danh sách cũ và log lỗi.
    - Proxy giữ nguyên từ danh sách cũ: **giữ nguyên trạng thái health và `udp_supported` hiện tại** để không gây đứt quãng traffic.
    - Proxy mới thêm: được đưa vào pool ở trạng thái chưa kiểm tra và **trigger probe ngay lập tức** trước khi mở vào vòng xoay.
    - Proxy bị xóa khỏi file: loại ngay khỏi pool.

### 5.6. Giám sát, Healthcheck nội bộ & Logging *(Mình đề xuất)*
- **Admin endpoint (`ADMIN_BIND`, mặc định `0.0.0.0:9090`, để rỗng để tắt):**
  - `GET /healthz`: trả `200 OK` khi có ít nhất 1 proxy healthy, ngược lại trả `503 Service Unavailable`.
  - `GET /status`: trả JSON tóm tắt `{ "total": N, "healthy": H, "unhealthy": U, "proxies": [{ "endpoint": "host:port", "healthy": bool, "exit_ip": "x.x.x.x" | null, "udp_supported": true | false | null, "last_check_ms": ..., "last_error": ... }] }` — **không bao giờ trả username/password**.
- **Self-healthcheck subcommand:** Binary hỗ trợ lệnh `proxy-rotator healthcheck` (đọc port từ `ADMIN_BIND`, mặc định gọi `http://127.0.0.1:9090/healthz`) để Docker `HEALTHCHECK` hoạt động ngay trên image tối giản không cần `curl`/`wget`. (Nếu tắt `ADMIN_BIND=""` thì tắt `healthcheck` tương ứng trong compose).
- **Logging:** `tracing` ra `stdout`, mức log qua `RUST_LOG` (mặc định `info`). Mọi upstream trong log chỉ hiển thị `host:port` (redact toàn bộ `user:pass`).
- **Graceful shutdown:** Bắt `SIGTERM` và `SIGINT`, ngừng nhận kết nối mới và chờ kết nối đang chạy đóng trong khoảng thời gian ngắn trước khi thoát.

### 5.7. Cấu hình qua Biến Môi Trường *(Mình đề xuất)*

| Biến môi trường | Mặc định | Ý nghĩa |
|---|---|---|
| `HTTP_BIND` | `0.0.0.0:8080` | Địa chỉ lắng nghe HTTP/HTTPS proxy |
| `SOCKS5_BIND` | `0.0.0.0:1080` | Địa chỉ lắng nghe SOCKS5 proxy (TCP + `UDP ASSOCIATE`) |
| `ADMIN_BIND` | `0.0.0.0:9090` | Địa chỉ `/healthz` và `/status` (để rỗng để tắt) |
| `UDP_ADVERTISE_IP` | *(rỗng = tự lấy từ TCP local IP)* | Ghi đè `BND.ADDR` trả về trong `UDP ASSOCIATE` (dùng khi test qua NAT/host) |
| `UDP_PORT_RANGE` | *(rỗng = port ephemeral `0`)* | Dải port UDP relay tùy chọn dạng `start-end` (vd `30000-30100`) nếu cần publish ra host |
| `PROXY_FILE` | `/config/proxies.txt` | Đường dẫn file chứa list upstream SOCKS5 |
| `HEALTH_CHECK_URL` | `https://api64.ipify.org?format=json` | URL đích để active health-check |
| `HEALTH_CHECK_INTERVAL_SECS` | `30` | Chu kỳ health-check (giây) |
| `HEALTH_CHECK_TIMEOUT_SECS` | `10` | Timeout mỗi lượt probe (giây) |
| `HEALTH_CHECK_CONCURRENCY` | `16` | Số lượng probe chạy đồng thời tối đa |
| `CONNECT_TIMEOUT_SECS` | `10` | Timeout kết nối/handshake tới upstream SOCKS5 (giây) |
| `IDLE_TIMEOUT_SECS` | `300` | Timeout khi kết nối TCP/UDP đã mở không có dữ liệu qua lại (`0` = tắt) |
| `MAX_RETRIES` | `3` | Số lần thử failover tối đa khi mở kết nối upstream lỗi |
| `RELOAD_POLL_INTERVAL_SECS` | `5` | Chu kỳ kiểm tra thay đổi file proxy (giây) |
| `RUST_LOG` | `info` | Mức log (`error`, `warn`, `info`, `debug`) |

### 5.8. Đóng gói Container & Mạng liên-Project
- **Dockerfile (multi-stage):**
  - Stage build: `rust:1-slim-bookworm` (hoặc tương đương), compile `--release` dùng `rustls` + `webpki-roots` (không phụ thuộc OpenSSL và CA store của OS).
  - Stage runtime: `debian:bookworm-slim` (hoặc `gcr.io/distroless/cc-debian12:nonroot`), chạy bằng user non-root, chỉ chứa binary `proxy-rotator`.
  - Khai báo `HEALTHCHECK` (`start_period=15s`, `interval=15s`, `timeout=5s`) gọi `["/usr/local/bin/proxy-rotator", "healthcheck"]`.
- **External Docker Network dùng chung (`proxy-net`):**
  - Tạo một lần duy nhất trên Docker host:
    ```bash
    docker network create proxy-net
    ```
  - *(Lý do dùng external network thay vì để compose của rotator tự tạo: vòng đời các project khác không bị khóa chặt vào stack rotator — có thể `docker compose down`/`up` rotator độc lập mà không gặp lỗi network đang có container khác bám vào.)*
  - Trên mạng nội bộ `proxy-net`, các container giao tiếp trực tiếp qua IP container nên **cả TCP lẫn UDP relay (port ephemeral)** đều hoạt động ngay mà không cần publish port ra host.
  - `docker-compose.yml` của **proxy-rotator**:
    - Gắn vào `proxy-net` (`external: true`) với `container_name: proxy-rotator` và network alias `proxy-rotator`.
    - Mount `./config:/config:ro` (kèm file mẫu `config/proxies.txt.example`).
    - Không mở port ra `0.0.0.0` trên host; cung cấp thêm `docker-compose.override.yml.example` bind `127.0.0.1:8080`, `127.0.0.1:1080`, `127.0.0.1:9090` (và chú thích cách mở thêm `UDP_PORT_RANGE` + `UDP_ADVERTISE_IP=127.0.0.1` nếu muốn test UDP từ máy host).
  - Cách một **project khác bất kỳ** kết nối vào:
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

---

## 6. Phần để ngỏ cho Builder quyết định (Left to the Builder)
- Lựa chọn các crate Rust cụ thể (miễn tuân thủ `tokio` + `rustls`, không kéo OpenSSL vào runtime), ví dụ dùng `hyper` hoặc HTTP/1.1 parser nhẹ cho cổng HTTP, viết thẳng SOCKS5 client/server (TCP + `UDP ASSOCIATE`) để kiểm soát chặt RFC 1928/1929 + phân loại lỗi, dùng `reqwest` (`socks` + `rustls-tls`) hoặc TLS client trực tiếp cho health-check.
- Tổ chức cấu trúc module bên trong `src/` (`config`, `pool`, `parser`, `health`, `http_proxy`, `socks5_proxy`, `admin`, `upstream`).
- Chiến lược kiểm thử tự động: unit tests cho parser, round-robin, phân loại lỗi failover, `udp_supported` tracking, redaction; integration tests dùng mock upstream SOCKS5 server (gồm cả proxy hỗ trợ UDP và proxy chỉ hỗ trợ TCP) + mock HTTP/HTTPS/UDP target server cục bộ (không phụ thuộc internet thật để test chạy ổn định trong sandbox/CI).
- Kích thước buffer I/O TCP, thời gian drain cụ thể khi shutdown (ví dụ 5–10s), và chi tiết format log.