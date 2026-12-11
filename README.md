# vpn-nodejs-lite

Bản siêu rút gọn **1 file (`index.js`)**, **0 dependency ngoài**, chạy **Xray-Core + Cloudflare Tunnel** (`*.trycloudflare.com` hoặc Named Tunnel).

## Chạy nhanh

```bash
cp .env.example .env
node index.js
```

Sau khi tunnel kết nối, link `vless://...` sẽ tự động in ra Console và lưu tại `./data/link.txt`.

## Các biến `.env` có thể chỉnh

| Biến | Mặc định | Mô tả |
|---|---|---|
| `PORT` | `127.0.0.1:8888` | Địa chỉ lắng nghe nội bộ của Xray |
| `XRAY_UUID` | *(tự tạo UUID v4)* | UUID VLESS |
| `TRANSPORT` | `xhttp` | `xhttp` hoặc `ws` |
| `XHTTP_MODE` | `auto` | `auto`, `packet-up`, `stream-up`, `stream-one` |
| `WS_PATH` | `/ws` | Đường dẫn WebSocket / xHTTP |
| `WS_HOST` | `trycloudflare.com` | `trycloudflare.com` hoặc domain riêng khi dùng `TUNNEL_TOKEN` |
| `TUNNEL_TOKEN` | *(trống)* | Token Cloudflare Named Tunnel (truyền qua env) |
| `REMARK` | `vpn-lite` | Tên cấu hình sau `#` |
| `FP` | `chrome` | uTLS fingerprint |
| `ALPN` | `h3,h2` | ALPN cho `xhttp` |
| `LOG_LEVEL` | `warning` | `none`, `error`, `warning`, `info` |
| `WEBHOOK_URL` | *(trống)* | Webhook POST JSON khi tunnel sẵn sàng |

## Kiểm thử

```bash
npm test
```
