# IoT Security Monitoring System

## Tên đề tài

**Xây dựng hệ thống giám sát và cảnh báo an toàn cho thiết bị IoT dựa trên phân tích dữ liệu thời gian thực**

## Mục tiêu

- Giả lập thiết bị IoT gửi dữ liệu cảm biến về backend.
- Thu thập dữ liệu thời gian thực qua HTTP API.
- Phân tích bất thường bằng rule-based detection.
- Sinh cảnh báo an toàn khi phát hiện nguy cơ.
- Xác thực thiết bị bằng API Key để ngăn giả mạo.
- Hiển thị dashboard giám sát thiết bị, dữ liệu cảm biến và cảnh báo.

## Công nghệ sử dụng

- Python Flask
- SQLite
- HTML CSS JavaScript
- Chart.js
- Python Requests

## Cấu trúc thư mục

```text
iot-monitoring-system/
├── backend/
│   ├── app.py
│   ├── database.py
│   ├── analyzer.py
│   ├── requirements.txt
│   └── iot_monitoring.db
├── simulator/
│   └── iot_simulator.py
├── dashboard/
│   ├── index.html
│   ├── style.css
│   └── script.js
└── README.md
```

## Hướng dẫn cài đặt và chạy backend

Mở terminal tại thư mục project:

```powershell
cd "C:\Users\Admin\Desktop\iot thầy dũng\iot-monitoring-system"
```

Cài đặt thư viện và chạy backend:

```powershell
cd backend
pip install -r requirements.txt
python app.py
```

Backend chạy tại:

```text
http://localhost:8000
```

API nhận dữ liệu IoT:

```text
http://localhost:8000/api/iot-data
```

## Hướng dẫn chạy simulator

Mở terminal khác tại thư mục project:

```powershell
cd "C:\Users\Admin\Desktop\iot thầy dũng\iot-monitoring-system"
cd simulator
python iot_simulator.py
```

Sau đó chọn kịch bản demo trong menu:

```text
1 - Normal data
2 - High temperature attack
3 - High humidity anomaly
4 - Unknown device attack
5 - Spam data attack
6 - Invalid data attack
7 - Auth failed attack
8 - Device ID spoofing attack
```

## Hướng dẫn mở dashboard

Sau khi chạy backend, mở dashboard bằng trình duyệt tại:

```text
http://localhost:8000
```

Dashboard và API backend cùng chạy trên port `8000`.

## Các kịch bản demo

- **Bình thường**: 5 thiết bị IoT gửi dữ liệu nhiệt độ, độ ẩm, chuyển động ở mức an toàn.
- **Nhiệt độ cao**: thiết bị `iot_02` gửi nhiệt độ cao để tạo cảnh báo `HIGH_TEMPERATURE`.
- **Độ ẩm cao**: thiết bị `iot_03` gửi độ ẩm cao để tạo cảnh báo `HIGH_HUMIDITY`.
- **Thiết bị lạ**: thiết bị `unknown_99` gửi dữ liệu vào hệ thống để tạo cảnh báo `UNKNOWN_DEVICE`.
- **Spam dữ liệu**: thiết bị `iot_04` gửi nhiều request trong thời gian ngắn để mô phỏng tấn công spam.
- **Dữ liệu sai định dạng**: simulator gửi JSON thiếu `temperature` hoặc `humidity` để tạo cảnh báo `INVALID_DATA`.
- **Xác thực thất bại**: simulator gửi thiếu API Key hoặc API Key sai để tạo cảnh báo `AUTH_FAILED`.
- **Giả mạo Device ID**: simulator dùng API Key của thiết bị này nhưng khai báo Device ID của thiết bị khác để tạo cảnh báo `DEVICE_ID_SPOOFING`.

## Ý nghĩa an toàn thông tin

- Phát hiện thiết bị lạ gửi dữ liệu trái phép vào hệ thống IoT.
- Xác thực thiết bị bằng API Key để hạn chế thiết bị giả mạo.
- Phát hiện hành vi giả mạo Device ID bằng API Key không khớp.
- Phát hiện dữ liệu bất thường như nhiệt độ/độ ẩm vượt ngưỡng hoặc giá trị không hợp lệ.
- Giám sát trạng thái thiết bị để hỗ trợ quản trị tài sản IoT.
- Hỗ trợ cảnh báo sớm nguy cơ tấn công vào hệ thống IoT.
- Minh họa quy trình thu thập, phân tích và hiển thị dữ liệu an toàn theo thời gian thực.

## API chính

### Kiểm tra backend

```http
GET /
```

### Gửi dữ liệu IoT

```http
POST /api/iot-data
```

Body mẫu:

```json
{
  "device_id": "iot_01",
  "device_name": "Temperature Sensor 01",
  "api_key": "KEY_IOT_01_123",
  "temperature": 30,
  "humidity": 70,
  "motion": 1,
  "timestamp": "2026-06-23 10:00:00"
}
```

### API Key thiết bị hợp lệ

```text
iot_01: KEY_IOT_01_123
iot_02: KEY_IOT_02_123
iot_03: KEY_IOT_03_123
iot_04: KEY_IOT_04_123
iot_05: KEY_IOT_05_123
```

Backend chỉ lưu `sensor_data` khi `device_id` và `api_key` xác thực hợp lệ. Nếu thiếu/sai API Key hoặc Device ID không khớp API Key, hệ thống vẫn lưu cảnh báo vào bảng `alerts`.

### Lấy danh sách thiết bị

```http
GET /api/devices
```

### Lấy dữ liệu cảm biến

```http
GET /api/sensor-data
```

### Lấy cảnh báo

```http
GET /api/alerts
```

### Lấy thống kê dashboard

```http
GET /api/summary
```

## Database

SQLite được tự tạo trong thư mục backend:

```text
backend/iot_monitoring.db
```

Gồm 3 bảng chính:

- `devices`: lưu thông tin thiết bị IoT.
- `sensor_data`: lưu dữ liệu cảm biến.
- `alerts`: lưu cảnh báo an toàn.

## Hướng phát triển

- Tích hợp MQTT Broker để mô phỏng giao tiếp IoT thực tế hơn.
- Thêm Machine Learning để phát hiện bất thường nâng cao.
- Gửi cảnh báo Telegram/Email khi phát hiện nguy cơ.
- Xác thực thiết bị bằng token để ngăn thiết bị giả mạo.
- Triển khai Docker để dễ đóng gói và triển khai hệ thống.
