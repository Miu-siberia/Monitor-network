# Dừa Tắc – giám sát sơ đồ mạng bằng Docker

Dashboard tối màu xanh ngọc để giám sát mạng, gồm các trang:

- **Tổng quan:** lời chào, thẻ số liệu, **đường đi chính** (Internet → … → switch truy cập), thiết bị mới đổi trạng thái, hoạt động gần đây.
- **Thiết bị:** tìm kiếm, lọc theo trạng thái/cơ sở, xem độ trễ 15 phút qua.
- **Sơ đồ mạng:** mỗi cơ sở là một khối, thiết bị xếp tầng theo vai trò.
- **Lưu lượng:** băng thông, mức tải từng link, biểu đồ nhỏ.
- **Hoạt động:** dòng thời gian mất kết nối/khôi phục, lưu vào `data/events.jsonl`.
- **Cài đặt:** đổi màu nhấn, xem trạng thái cảnh báo và thông tin bộ thu.
- **Đăng nhập:** bật khi đặt `DUATAC_USER` / `DUATAC_PASS`. Phiên đăng nhập giữ 7 ngày.

- **Tự phát hiện:** quét các subnet khai báo, tự thêm thiết bị vào sơ đồ, tự nối link (LLDP / CDP / bảng MAC / gateway), sơ đồ cập nhật ngay không cần tải lại. Báo khi có **thiết bị lạ vào mạng**.

Bấm vào thiết bị ở bất kỳ trang nào để mở khung chi tiết: các cổng, các link nối tới, độ trễ.

Bộ thu chạy nền:

- **Thiết bị:** ping / TCP port / SNMP. Hiển thị xanh/đỏ, độ trễ, uptime.
- **Link:** trạng thái cổng thật (ifOperStatus) và băng thông vào/ra qua SNMP v2c. Link càng tải nặng thì vẽ càng dày.
- Kéo thả bố cục rồi bấm **Lưu bố cục**. Nhóm được vẽ thành khung "Cơ sở 1 / Cơ sở 2".
- Lưu nhật ký sự kiện, gửi **cảnh báo Telegram**, đẩy **webhook sang Home Assistant**.
- Có `/metrics` theo chuẩn Prometheus, nối Grafana được luôn.
- Sửa `config/config.yaml` là app tự nạp lại, không cần restart.

## Cấu trúc

```
duatac/
├─ docker-compose.yml
├─ Dockerfile
├─ requirements.txt
├─ app/                 # backend FastAPI + giao diện web
├─ config/config.yaml   # khai báo thiết bị + link
└─ data/                # bố cục đã lưu (tự tạo)
```

## Chạy trên Synology (Container Manager)

1. Giải nén vào `/volume2/docker/duatac` (dùng File Station).
2. Mở Container Manager → **Dự án → Tạo** → đặt tên `duatac`. Đường dẫn chọn `/volume2/docker/duatac`, chọn "Sử dụng docker-compose.yml có sẵn" → Tiếp → Hoàn tất. Lần đầu sẽ build image mất khoảng 1–2 phút.
3. Mở `http://192.168.2.171:8088`.

Chạy bằng SSH cũng được:

```bash
cd /volume2/docker/duatac && sudo docker compose up -d --build
```

## Chạy trên PC Windows (Docker Desktop)

```powershell
cd D:\duatac
docker compose -f docker-compose.windows.yml up -d --build
```

`docker-compose.yml` mặc định chạy `network_mode: host` (dành cho Synology/Linux) để đọc được bảng ARP của máy, lấy MAC và hãng sản xuất. Docker Desktop không hỗ trợ đầy đủ chế độ này nên dùng file `.windows.yml` (mạng bridge, MAC lấy từ router qua SNMP).

Container đi ra ngoài qua mạng của máy Windows. Vì vậy nếu máy đang mở VPN tới VAA thì container cũng tới được thiết bị bên đó. Một số phần mềm VPN chặn traffic từ WSL2. Gặp trường hợp này thì thử `docker exec duatac ping <IP>` để kiểm tra.

## Khai báo thiết bị

Xem chú thích ngay trong `config/config.yaml`. Tóm tắt:

```yaml
devices:
  - {id: ar1, name: Arista1, host: 192.168.99.2, type: switch, group: cs1, snmp: true}
  - {id: zbx, name: Zabbix, host: 192.168.99.10, type: server, check: "tcp:10051"}
links:
  - {from: fg1, from_if: port3, to: ar1, to_if: Ethernet2}
```

- `from_if` / `to_if` phải đúng **ifName** trên SNMP. Cách kiểm tra:
  `docker exec duatac snmpbulkwalk -v2c -c ZBX-RO -On <IP> 1.3.6.1.2.1.31.1.1.1.1`
  (Cisco trả về dạng `Gi0/1`, `Po41`; Arista `Ethernet1`; MikroTik `ether1`; FortiGate `port1`.)
- Thiết bị có ACL hoặc SNMP view giới hạn nguồn thì phải cho phép IP của máy chạy Dừa Tắc. Nếu chạy trên NAS, đó là 192.168.2.171 hoặc IP sau NAT/VPN.
- Cổng sai tên sẽ hiện `missing` trong khung chi tiết thiết bị.

## Tự phát hiện thiết bị

```yaml
discovery:
  interval: 300
  subnets:
    - {cidr: 192.168.99.0/24, group: cs1}
    - {cidr: 192.168.2.0/24, name: "Mạng nhà", gateway: 192.168.2.1}
  communities: [ZBX-RO, labcomm, public]
  alert_new: true
  forget_after_days: 7
```

Mỗi lần quét: ping cả dải → đọc ARP (của máy và của router qua SNMP) → tra DNS ngược, quét vài cổng TCP, thử SNMP để biết hãng/loại → đọc LLDP/CDP để nối switch–router → đọc bảng MAC của switch để biết máy nào cắm cổng nào → máy còn lại nối tạm về gateway (nét chấm).

- Thiết bị hạ tầng (router, switch, firewall, AP, NAS, server, camera, hoặc có SNMP) được theo dõi và cảnh báo như thiết bị khai báo tay.
- Thiết bị đầu cuối (điện thoại, laptop...) đi/về là bình thường: hiện "Ngoại tuyến" màu xám, không báo động. Bật lại "Theo dõi và cảnh báo" trong khung chi tiết nếu cần.
- Đổi tên/loại/nhóm thiết bị tự phát hiện ngay trong khung chi tiết (lưu ở `data/aliases.json`), hoặc bấm "Sao chép YAML" để ghim vào `config.yaml`.
- Lần quét đầu chỉ ghi nhận; từ lần sau, thiết bị chưa từng thấy sẽ tạo sự kiện "vừa vào mạng" và báo Telegram/HA.
- Muốn nối link LLDP, bật LLDP trên thiết bị (Cisco: `lldp run`; Arista, MikroTik bật sẵn) và cho phép SNMP từ IP máy chạy Dừa Tắc.

## Tổng quan: lời chào và đường đi chính

```yaml
greeting_name: "Nguyễn"
paths:
  - name: "Cơ sở 1: Internet → truy cập"
    nodes: [inet, r1, ar1, sw1, zbx]   # các id thiết bị theo thứ tự, nên có link giữa từng cặp
```

## Cảnh báo

Bỏ dấu `#` trong `docker-compose.yml`, điền giá trị rồi chạy lại `docker compose up -d`:

- **Telegram:** điền `TELEGRAM_BOT_TOKEN` (tạo bot qua @BotFather) và `TELEGRAM_CHAT_ID`.
- **Home Assistant:** điền `DUATAC_WEBHOOK_URL=http://<HA>:8123/api/webhook/duatac`, rồi tạo automation trong HA:

```yaml
alias: Dừa Tắc cảnh báo
triggers:
  - trigger: webhook
    webhook_id: duatac
    local_only: true
actions:
  - action: persistent_notification.create
    data:
      title: Dừa Tắc
      message: "{{ trigger.json.message }}"
```

Muốn HA đọc số liệu (sensor) thì dùng REST sensor trỏ vào `http://<máy-chạy-dừa-tắc>:8088/api/state`.

## Grafana / Prometheus

Thêm vào `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: duatac
    static_configs: [{targets: ["192.168.2.171:8088"]}]
```

Các metric: `duatac_device_up`, `duatac_device_latency_ms`, `duatac_link_up`, `duatac_link_bps`.

## Bảo mật

Đặt `DUATAC_USER` / `DUATAC_PASS` trước khi đưa ra Internet qua DSM Reverse Proxy (nên dùng HTTPS). Trang `/metrics` nhận cả Basic Auth để Prometheus đăng nhập được. SNMP v2c gửi community dạng rõ, nên chỉ dùng trong mạng nội bộ hoặc qua VPN.

## API

| Đường dẫn | Mô tả |
|---|---|
| `GET /api/topology` | Thiết bị, link, nhóm, vị trí |
| `GET /api/state` | Trạng thái realtime + sự kiện |
| `POST/DELETE /api/layout` | Lưu / xóa bố cục |
| `POST /api/scan` | Quét lại ngay |
| `POST /api/discover` | Quét mạng LAN ngay (tự phát hiện) |
| `POST /api/device/<id>` | Đổi tên/loại/nhóm/ghi chú/theo dõi cho thiết bị tự phát hiện |
| `GET /api/info` | Thông tin bộ thu |
| `GET /metrics` | Prometheus |
| `GET /healthz` | Kiểm tra sống |
