import json
import os
import platform
import random
import shutil
import socket
import sys
from datetime import datetime, timedelta

import requests
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

from analyzer import VALID_DEVICES, analyze_sensor_data, authenticate_device
from dataset_analysis import analyze_dataset
from database import (
    clear_alerts,
    get_alerts,
    get_connection,
    get_devices,
    get_latest_sensor_data,
    init_db,
    insert_alert,
    insert_or_update_device,
    insert_sensor_data,
    rows_to_list,
    set_device_mitigation,
    clear_device_mitigation,
    update_device_status,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHBOARD_DIR = os.path.join(BASE_DIR, "dashboard")

app = Flask(__name__)
CORS(app)
init_db()

OFFLINE_TIMEOUT_SECONDS = 30
OFFLINE_ALERT_COOLDOWN_SECONDS = 60
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
SETTINGS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "settings.json")
LOCAL_SETTINGS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "settings.local.json")
DEFAULT_SETTINGS = {
    "telegram_enabled": os.getenv("TELEGRAM_ENABLED", "false").lower() == "true",
    "telegram_bot_token": os.getenv("TELEGRAM_BOT_TOKEN", ""),
    "telegram_chat_id": os.getenv("TELEGRAM_CHAT_ID", ""),
    "gemini_api_key": os.getenv("GEMINI_API_KEY", ""),
    "gemini_model": os.getenv("GEMINI_MODEL", "gemini-1.5-flash"),
}


def load_settings():
    loaded_settings = DEFAULT_SETTINGS.copy()

    for path in (SETTINGS_PATH, LOCAL_SETTINGS_PATH):
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as file:
                loaded_settings.update(json.load(file))
        except (OSError, json.JSONDecodeError) as error:
            print(f"Load settings error from {path}: {error}")

    return loaded_settings


def save_settings():
    try:
        with open(LOCAL_SETTINGS_PATH, "w", encoding="utf-8") as file:
            json.dump(settings, file, ensure_ascii=False, indent=2)
        return True
    except OSError as error:
        print(f"Save settings error: {error}")
        return False


settings = load_settings()


def send_telegram_message(message):
    if not settings["telegram_enabled"]:
        return False, "Telegram notification is disabled"
    if not settings["telegram_bot_token"] or not settings["telegram_chat_id"]:
        return False, "Missing bot token or chat id"

    try:
        response = requests.post(
            f"https://api.telegram.org/bot{settings['telegram_bot_token']}/sendMessage",
            json={"chat_id": settings["telegram_chat_id"], "text": message},
            timeout=10,
        )
        if response.ok:
            return True, "Telegram message sent"
        try:
            detail = response.json().get("description", response.text)
        except ValueError:
            detail = response.text
        return False, f"Telegram API error {response.status_code}: {detail}"
    except requests.exceptions.RequestException as error:
        print(f"Telegram notification error: {error}")
        return False, str(error)


def notify_alert(alert):
    send_telegram_message(
        f"IoT Alert\nDevice: {alert['device_id']}\nType: {alert['alert_type']}\nSeverity: {alert['severity']}\nMessage: {alert['message']}\nTime: {alert['timestamp']}"
    )


def get_telegram_status():
    configured = bool(settings["telegram_bot_token"] and settings["telegram_chat_id"])
    enabled = bool(settings["telegram_enabled"])
    if enabled and configured:
        label = "Đang bật và đã cấu hình"
    elif enabled:
        label = "Đang bật nhưng thiếu token/chat id"
    elif configured:
        label = "Đã cấu hình nhưng đang tắt"
    else:
        label = "Chưa cấu hình"
    return {
        "enabled": enabled,
        "configured": configured,
        "active": enabled and configured,
        "label": label,
    }


def get_valid_devices():
    return [device for device in get_devices() if device.get("device_id") in VALID_DEVICES]


def get_valid_alerts(limit=50):
    return [alert for alert in get_alerts(1000000) if alert.get("device_id") in VALID_DEVICES][:limit]


MITIGATION_POLICIES = {
    "UNKNOWN_DEVICE": ("quarantined", "Network quarantine", "Cô lập VLAN, chặn IP nguồn và yêu cầu kiểm tra asset inventory"),
    "AUTH_FAILED": ("blocked", "Auth lockout", "Khóa phiên/API key tạm thời, yêu cầu rotate key và xác minh danh tính"),
    "DEVICE_ID_SPOOFING": ("blocked", "Identity spoofing block", "Chặn device ID/API key pair, giữ dữ liệu để điều tra giả mạo"),
    "SPAM_TRAFFIC": ("blocked", "Rate-limit block", "Chặn request burst, áp dụng rate limit và tách khỏi controller"),
    "INVALID_DATA": ("quarantined", "Payload validation quarantine", "Không nhận sensor payload lỗi, chuyển thiết bị sang khu kiểm tra dữ liệu"),
    "ABNORMAL_VALUE": ("quarantined", "Telemetry sanity quarantine", "Cách ly dữ liệu vượt giới hạn vật lý để tránh làm sai dashboard"),
    "HIGH_TEMPERATURE": ("quarantined", "Safety shutdown", "Tạm cô lập thiết bị và kích hoạt kiểm tra môi trường/phần cứng"),
    "HIGH_HUMIDITY": ("quarantined", "Environment risk quarantine", "Giữ thiết bị trong trạng thái giám sát hạn chế để kiểm tra độ ẩm"),
    "FIRMWARE_TAMPERING": ("blocked", "Firmware integrity block", "Khóa thiết bị, yêu cầu reflash firmware và xác thực checksum"),
}
BLOCKED_STATUSES = {"blocked", "quarantined"}


def get_device_record(device_id):
    return next((device for device in get_devices() if device.get("device_id") == device_id), None)


def is_device_blocked(device_id):
    device = get_device_record(device_id)
    if not device:
        return False, None
    blocked = device.get("status") in BLOCKED_STATUSES or device.get("mitigation_status") == "ACTIVE"
    return blocked, device


def resolve_mitigation(alert):
    return MITIGATION_POLICIES.get(alert.get("alert_type"))


def apply_alert_mitigation(alert):
    policy = resolve_mitigation(alert)
    device_id = alert.get("device_id")
    if not policy or device_id not in VALID_DEVICES:
        return None

    status, reason, action = policy
    set_device_mitigation(device_id, status, reason, action)
    timestamp = datetime.now().strftime(TIME_FORMAT)
    message = f"IPS action: {action}. Lý do: {alert.get('alert_type')} - {alert.get('message')}"
    insert_alert(device_id, "MITIGATION_APPLIED", "CRITICAL", message, timestamp)
    mitigation_alert = {
        "device_id": device_id,
        "alert_type": "MITIGATION_APPLIED",
        "severity": "CRITICAL",
        "message": message,
        "timestamp": timestamp,
    }
    notify_alert(mitigation_alert)
    return mitigation_alert


def save_demo_alert(device_id, alert_type, severity, message, notify=True):
    timestamp = datetime.now().strftime(TIME_FORMAT)
    insert_alert(device_id, alert_type, severity, message, timestamp)
    alert = {
        "device_id": device_id,
        "alert_type": alert_type,
        "severity": severity,
        "message": message,
        "timestamp": timestamp,
    }
    if notify:
        notify_alert(alert)
    return alert


def inject_sensor_impact(device_id, temperature, humidity, motion):
    timestamp = datetime.now().strftime(TIME_FORMAT)
    insert_sensor_data(device_id, temperature, humidity, motion, timestamp)
    insert_or_update_device(device_id, f"Compromised Device {device_id[-2:]}", "online", timestamp)


def apply_security_impact(scenario):
    impacts = {
        "unknown-device": {
            "alert": ("iot_01", "UNKNOWN_DEVICE", "CRITICAL", "Thiết bị lạ cố gắng truy cập, gateway tạm khóa iot_01 để cô lập vùng mạng"),
            "status": ("iot_01", "offline"),
            "sensor": ("iot_01", 0, 0, 0),
            "impact": "iot_01 bị chuyển OFF để mô phỏng cơ chế cô lập khi phát hiện thiết bị lạ trong mạng.",
        },
        "invalid-api-key": {
            "alert": ("iot_02", "AUTH_FAILED", "CRITICAL", "API Key sai liên tục, iot_02 bị khóa phiên kết nối"),
            "status": ("iot_02", "offline"),
            "sensor": ("iot_02", 0, 0, 0),
            "impact": "iot_02 bị OFF vì hệ thống khóa thiết bị sau nhiều lần xác thực thất bại.",
        },
        "spoofing": {
            "alert": ("iot_03", "DEVICE_ID_SPOOFING", "CRITICAL", "Phát hiện giả mạo Device ID, dữ liệu iot_03 bị nhiễu bất thường"),
            "status": ("iot_03", "online"),
            "sensor": ("iot_03", 88.8, 12.5, 1),
            "impact": "iot_03 vẫn ON nhưng bảng sensor/chart xuất hiện dữ liệu bất thường do giả mạo định danh.",
        },
        "high-temperature": {
            "alert": ("iot_04", "HIGH_TEMPERATURE", "HIGH", "Nhiệt độ iot_04 tăng đột biến, nghi ngờ bị điều khiển sai"),
            "status": ("iot_04", "online"),
            "sensor": ("iot_04", 96.5, 34.2, 1),
            "impact": "iot_04 bị bơm dữ liệu nhiệt độ cao, biểu đồ và sensor table thay đổi ngay.",
        },
        "high-humidity": {
            "alert": ("iot_05", "HIGH_HUMIDITY", "MEDIUM", "Độ ẩm iot_05 vượt ngưỡng, nguy cơ ảnh hưởng phần cứng"),
            "status": ("iot_05", "online"),
            "sensor": ("iot_05", 29.5, 96.8, 0),
            "impact": "iot_05 sinh dữ liệu độ ẩm cao để mô phỏng rủi ro môi trường tác động thiết bị.",
        },
        "spam": {
            "alert": ("iot_06", "SPAM_TRAFFIC", "HIGH", "iot_06 gửi request dồn dập, hệ thống giảm tải bằng cách tắt thiết bị"),
            "status": ("iot_06", "offline"),
            "sensor": ("iot_06", 0, 0, 1),
            "impact": "iot_06 bị OFF để mô phỏng mitigation khi thiết bị spam/DoS gateway.",
        },
        "invalid-data": {
            "alert": ("iot_07", "INVALID_DATA", "HIGH", "Payload iot_07 sai định dạng, dữ liệu cảm biến bị rơi về 0"),
            "status": ("iot_07", "online"),
            "sensor": ("iot_07", 0, 0, 0),
            "impact": "iot_07 vẫn ON nhưng sensor data hiển thị giá trị lỗi 0/0 do payload sai.",
        },
        "abnormal-value": {
            "alert": ("iot_08", "ABNORMAL_VALUE", "HIGH", "iot_08 trả về giá trị vượt giới hạn vật lý"),
            "status": ("iot_08", "online"),
            "sensor": ("iot_08", -25.0, 140.0, 1),
            "impact": "iot_08 tạo giá trị phi lý trên sensor table/chart để mô phỏng data tampering.",
        },
        "offline": {
            "alert": ("iot_09", "DEVICE_OFFLINE", "CRITICAL", "iot_09 mất kết nối sau tấn công hoặc mất nguồn"),
            "status": ("iot_09", "offline"),
            "sensor": ("iot_09", 0, 0, 0),
            "impact": "iot_09 chuyển OFF, tổng số offline tăng và log critical được ghi.",
        },
        "firmware": {
            "alert": ("iot_10", "FIRMWARE_TAMPERING", "CRITICAL", "Firmware iot_10 bị thay đổi, thiết bị bị cô lập"),
            "status": ("iot_10", "offline"),
            "sensor": ("iot_10", 101.0, 5.0, 1),
            "impact": "iot_10 bị OFF và sensor data cuối cùng bất thường để mô phỏng firmware bị can thiệp.",
        },
    }

    definition = impacts.get(scenario)
    if definition is None:
        return None

    device_id, status = definition["status"]
    alert = save_demo_alert(*definition["alert"])
    inject_sensor_impact(*definition["sensor"])
    mitigation_alert = apply_alert_mitigation(alert)
    if mitigation_alert is None:
        update_device_status(device_id, status)
    impacts = [definition["impact"]]
    if mitigation_alert:
        impacts.append(mitigation_alert["message"])
    return {"alert": alert, "mitigation_alert": mitigation_alert, "impact": " ".join(impacts)}


def cleanup_invalid_records():
    conn = get_connection()
    if conn is None:
        return False

    try:
        placeholders = ",".join("?" for _ in VALID_DEVICES)
        cursor = conn.cursor()
        cursor.execute(f"DELETE FROM alerts WHERE device_id NOT IN ({placeholders})", tuple(VALID_DEVICES))
        cursor.execute(f"DELETE FROM devices WHERE device_id NOT IN ({placeholders})", tuple(VALID_DEVICES))
        conn.commit()
        return True
    except Exception as error:
        print(f"Cleanup invalid records error: {error}")
        return False
    finally:
        conn.close()


cleanup_invalid_records()


def parse_timestamp(value):
    if not value:
        return None
    for fmt in (TIME_FORMAT, "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def has_recent_offline_alert(cursor, device_id, now):
    cooldown_time = (now - timedelta(seconds=OFFLINE_ALERT_COOLDOWN_SECONDS)).strftime(TIME_FORMAT)
    cursor.execute(
        """
        SELECT id FROM alerts
        WHERE device_id = ? AND alert_type = 'DEVICE_OFFLINE' AND timestamp >= ?
        ORDER BY id DESC LIMIT 1
        """,
        (device_id, cooldown_time),
    )
    return cursor.fetchone() is not None


def check_offline_devices():
    now = datetime.now()
    offline_devices = []
    conn = get_connection()
    if conn is None:
        return offline_devices

    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices")
        devices = cursor.fetchall()

        for device in devices:
            if device["device_id"] not in VALID_DEVICES:
                continue

            last_seen = parse_timestamp(device["last_seen"])
            if last_seen is None:
                continue

            seconds_since_last_seen = (now - last_seen).total_seconds()
            if seconds_since_last_seen > OFFLINE_TIMEOUT_SECONDS:
                if not has_recent_offline_alert(cursor, device["device_id"], now):
                    cursor.execute(
                        """
                        INSERT INTO alerts (device_id, alert_type, severity, message, timestamp)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            device["device_id"],
                            "DEVICE_OFFLINE",
                            "MEDIUM",
                            "Thiết bị mất kết nối quá thời gian cho phép",
                            now.strftime(TIME_FORMAT),
                        ),
                    )

                offline_device = dict(device)
                offline_device["status"] = "offline"
                offline_devices.append(offline_device)

        conn.commit()
        return offline_devices
    except Exception as error:
        print(f"Check offline devices error: {error}")
        return []
    finally:
        conn.close()


@app.route("/")
def home():
    return send_from_directory(DASHBOARD_DIR, "index.html")


@app.route("/<path:filename>")
def dashboard_assets(filename):
    return send_from_directory(DASHBOARD_DIR, filename)


@app.route("/api/iot-data", methods=["POST"])
def receive_iot_data():
    # Kiểm tra request có phải JSON hợp lệ hay không.
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "JSON không hợp lệ", "alerts": []}), 400

    # Nếu timestamp không được gửi lên thì tự lấy thời gian hiện tại.
    if not data.get("timestamp"):
        data["timestamp"] = datetime.now().strftime(TIME_FORMAT)

    device_id = data.get("device_id")
    device_name = data.get("device_name", device_id or "Unknown Device")
    timestamp = data.get("timestamp")

    try:
        # Xác thực thiết bị bằng API Key trước khi lưu dữ liệu cảm biến.
        is_authenticated, _ = authenticate_device(data)

        blocked, blocked_device = is_device_blocked(device_id)
        if blocked:
            blocked_alert = {
                "device_id": device_id,
                "alert_type": "BLOCKED_DEVICE_TRAFFIC",
                "severity": "CRITICAL",
                "message": f"Controller từ chối dữ liệu vì thiết bị đang {blocked_device.get('status')}. Biện pháp: {blocked_device.get('mitigation_action') or 'đang bị cách ly'}",
                "timestamp": timestamp,
            }
            insert_alert(
                blocked_alert["device_id"],
                blocked_alert["alert_type"],
                blocked_alert["severity"],
                blocked_alert["message"],
                blocked_alert["timestamp"],
            )
            return jsonify({"status": "blocked", "message": "Thiết bị đang bị IDS/IPS cô lập, dữ liệu không được đưa vào hệ thống", "alerts": [blocked_alert]}), 423

        # Phân tích dữ liệu để phát hiện bất thường theo rule-based detection và lỗi xác thực.
        alerts = analyze_sensor_data(data)

        device_ip = data.get("ip_address") or data.get("ip") or request.headers.get("X-Forwarded-For", request.remote_addr)
        if isinstance(device_ip, str) and "," in device_ip:
            device_ip = device_ip.split(",", 1)[0].strip()
        ping_ms = data.get("ping_ms")
        connection_type = data.get("connection_type") or data.get("connection") or "HTTP/API"

        # Chỉ lưu/cập nhật thiết bị và sensor_data khi xác thực hợp lệ.
        if is_authenticated and device_id:
            insert_or_update_device(device_id, device_name, "online", timestamp, device_ip, ping_ms, connection_type)

            if all(field in data for field in ["device_id", "temperature", "humidity", "motion", "timestamp"]):
                insert_sensor_data(
                    data["device_id"],
                    float(data["temperature"]),
                    float(data["humidity"]),
                    int(data["motion"]),
                    data["timestamp"],
                )

        # Dù xác thực thất bại vẫn lưu cảnh báo vào bảng alerts.
        mitigation_alerts = []
        for alert in alerts:
            insert_alert(
                alert["device_id"],
                alert["alert_type"],
                alert["severity"],
                alert["message"],
                alert["timestamp"],
            )
            notify_alert(alert)
            mitigation_alert = apply_alert_mitigation(alert)
            if mitigation_alert:
                mitigation_alerts.append(mitigation_alert)

        alerts.extend(mitigation_alerts)

        if not is_authenticated:
            return jsonify({"status": "error", "message": "Xác thực thiết bị thất bại", "alerts": alerts}), 401

        return jsonify({"status": "success", "message": "Dữ liệu IoT đã được xử lý", "alerts": alerts}), 201
    except (TypeError, ValueError) as error:
        return jsonify({"status": "error", "message": f"Dữ liệu không hợp lệ: {error}", "alerts": []}), 400
    except Exception as error:
        return jsonify({"status": "error", "message": f"Lỗi hệ thống: {error}", "alerts": []}), 500


@app.route("/api/check-offline", methods=["GET"])
def api_check_offline():
    offline_devices = check_offline_devices()
    return jsonify(offline_devices)


@app.route("/api/devices", methods=["GET"])
def api_get_devices():
    return jsonify(get_valid_devices())


@app.route("/api/devices/<device_id>/status", methods=["PUT"])
def api_update_device_status(device_id):
    data = request.get_json(silent=True) or {}
    status = str(data.get("status", "")).lower()
    if status not in {"online", "offline"}:
        return jsonify({"status": "error", "message": "Status chỉ được là online hoặc offline"}), 400

    device = clear_device_mitigation(device_id) if status == "online" else update_device_status(device_id, status, "MANUAL", "Manual shutdown", "Thiết bị được tắt thủ công từ dashboard")
    if device is None:
        return jsonify({"status": "error", "message": "Không tìm thấy thiết bị"}), 404

    status_alert = {
        "device_id": device_id,
        "alert_type": "DEVICE_TURNED_ON" if status == "online" else "DEVICE_TURNED_OFF",
        "severity": "GOOD" if status == "online" else "CRITICAL",
        "message": "Thiết bị đã được bật thủ công" if status == "online" else "Thiết bị đã được tắt thủ công",
        "timestamp": datetime.now().strftime(TIME_FORMAT),
    }
    insert_alert(
        status_alert["device_id"],
        status_alert["alert_type"],
        status_alert["severity"],
        status_alert["message"],
        status_alert["timestamp"],
    )
    notify_alert(status_alert)

    return jsonify({"status": "success", "device": device})


@app.route("/api/demo-lab/random-toggle", methods=["POST"])
def api_demo_lab_random_toggle():
    devices = get_valid_devices()
    if not devices:
        return jsonify({"status": "error", "message": "Không có thiết bị để demo"}), 404

    devices = [device for device in devices if device.get("mitigation_status") != "ACTIVE" and device.get("status") not in BLOCKED_STATUSES]
    if not devices:
        return jsonify({"status": "error", "message": "Tất cả thiết bị đang bị cô lập hoặc không có thiết bị khả dụng để demo"}), 409

    selected_devices = random.sample(devices, k=random.randint(1, min(3, len(devices))))
    changed_devices = []
    now = datetime.now().strftime(TIME_FORMAT)
    for device in selected_devices:
        current_status = str(device.get("status", "offline")).lower()
        next_status = "offline" if current_status == "online" else "online"
        updated_device = update_device_status(device["device_id"], next_status)
        if updated_device is None:
            continue

        status_alert = {
            "device_id": device["device_id"],
            "alert_type": "DEMO_LAB_TURNED_ON" if next_status == "online" else "DEMO_LAB_TURNED_OFF",
            "severity": "GOOD" if next_status == "online" else "CRITICAL",
            "message": "Auto Demo Lab đã bật thiết bị" if next_status == "online" else "Auto Demo Lab đã tắt thiết bị",
            "timestamp": now,
        }
        insert_alert(
            status_alert["device_id"],
            status_alert["alert_type"],
            status_alert["severity"],
            status_alert["message"],
            status_alert["timestamp"],
        )
        notify_alert(status_alert)
        changed_devices.append(updated_device)

    return jsonify({"status": "success", "changed_devices": changed_devices})


@app.route("/api/security-demo/<scenario>", methods=["POST"])
def api_security_demo(scenario):
    scenarios = [
        "unknown-device",
        "invalid-api-key",
        "spoofing",
        "high-temperature",
        "high-humidity",
        "spam",
        "invalid-data",
        "abnormal-value",
        "offline",
        "firmware",
    ]

    if scenario == "all":
        results = [apply_security_impact(item) for item in scenarios]
        results = [item for item in results if item is not None]
        send_telegram_message(f"IoT Security Demo Lab: đã chạy {len(results)} kịch bản, thiết bị và dữ liệu đã bị tác động mô phỏng")
        return jsonify({"status": "success", "alerts": [item["alert"] for item in results], "impacts": [item["impact"] for item in results]})

    result = apply_security_impact(scenario)
    if result is None:
        return jsonify({"status": "error", "message": "Kịch bản demo không hợp lệ"}), 404

    return jsonify({"status": "success", "alerts": [result["alert"]], "impacts": [result["impact"]]})


@app.route("/api/settings", methods=["GET", "PUT"])
def api_settings():
    if request.method == "GET":
        telegram_status = get_telegram_status()
        return jsonify(
            {
                "telegram_enabled": settings["telegram_enabled"],
                "telegram_chat_id": settings["telegram_chat_id"],
                "telegram_configured": telegram_status["configured"],
                "telegram_active": telegram_status["active"],
                "telegram_status": telegram_status["label"],
                "gemini_configured": bool(settings.get("gemini_api_key")),
                "gemini_model": settings.get("gemini_model", "gemini-1.5-flash"),
            }
        )

    data = request.get_json(silent=True) or {}
    if "telegram_enabled" in data:
        settings["telegram_enabled"] = bool(data.get("telegram_enabled"))
    if "telegram_chat_id" in data:
        settings["telegram_chat_id"] = str(data.get("telegram_chat_id", settings["telegram_chat_id"])).strip()
    token = str(data.get("telegram_bot_token", "")).strip()
    gemini_key = str(data.get("gemini_api_key", "")).strip()
    gemini_model = normalize_gemini_model(data.get("gemini_model", settings.get("gemini_model", "gemini-1.5-flash")))
    if token:
        settings["telegram_bot_token"] = token
    elif "telegram_enabled" in data and not settings["telegram_enabled"]:
        settings["telegram_bot_token"] = ""
    if gemini_key:
        settings["gemini_api_key"] = gemini_key
    if "gemini_model" in data:
        settings["gemini_model"] = gemini_model
    if not save_settings():
        return jsonify({"status": "error", "message": "Không thể lưu cấu hình xuống file"}), 500
    return jsonify({"status": "success", "message": "Đã lưu cấu hình"})


@app.route("/api/settings/test-telegram", methods=["POST"])
def api_test_telegram():
    success, message = send_telegram_message("IoT Monitoring: test Telegram notification")
    if success:
        return jsonify({"status": "success", "message": "Đã gửi thông báo test"})
    return jsonify({"status": "error", "message": message}), 400


def build_ai_context(question, devices, alerts):
    return (
        "Bạn là trợ lý SOC cho lab IoT Security Monitoring. Trả lời tiếng Việt, ngắn gọn, có hành động xử lý cụ thể.\n"
        f"Câu hỏi: {question or 'Tóm tắt hệ thống'}\n"
        f"Thiết bị: {json.dumps(devices, ensure_ascii=False)}\n"
        f"Log gần nhất: {json.dumps(alerts, ensure_ascii=False)}\n"
        "Tập trung vào trạng thái online/offline/blocked/quarantined, IP, ping, mitigation_reason và mitigation_action."
    )


def normalize_gemini_model(model):
    value = str(model or "gemini-1.5-flash").strip()
    if not value:
        return "gemini-1.5-flash"
    if "/" in value:
        value = value.rsplit("/", 1)[-1]
    if value.startswith("models/"):
        value = value.replace("models/", "", 1)
    return value


def ask_gemini(prompt):
    api_key = settings.get("gemini_api_key", "")
    if not api_key:
        return None

    model = normalize_gemini_model(settings.get("gemini_model"))
    response = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        params={"key": api_key},
        json={"contents": [{"parts": [{"text": prompt}]}]},
        timeout=20,
    )
    response.raise_for_status()
    data = response.json()
    return data["candidates"][0]["content"]["parts"][0]["text"].strip()


def fallback_ai_answer(question, devices, alerts):
    online_devices = len([device for device in devices if device.get("status") == "online"])
    blocked_devices = [device for device in devices if device.get("status") in BLOCKED_STATUSES or device.get("mitigation_status") == "ACTIVE"]
    offline_devices = len(devices) - online_devices - len(blocked_devices)
    latest_alert = alerts[0] if alerts else None
    answer = (
        f"Phân tích nhanh: hệ thống có {len(devices)} thiết bị, {online_devices} ON, {offline_devices} OFF và {len(blocked_devices)} đang bị cô lập/chặn. "
        f"Log mới nhất: {latest_alert['alert_type']} trên {latest_alert['device_id']} - {latest_alert['message']}."
        if latest_alert
        else f"Phân tích nhanh: hệ thống có {len(devices)} thiết bị, {online_devices} ON, {offline_devices} OFF và {len(blocked_devices)} đang bị cô lập/chặn."
    )
    if blocked_devices:
        names = ", ".join(f"{device['device_id']} ({device.get('mitigation_reason')})" for device in blocked_devices[:5])
        answer += f" Thiết bị cần xử lý: {names}."
    if question:
        answer += f" Câu hỏi: {question}"
    return answer


@app.route("/api/ai-analyze", methods=["POST"])
def api_ai_analyze():
    data = request.get_json(silent=True) or {}
    question = str(data.get("question", "")).strip()
    devices = get_valid_devices()
    alerts = get_valid_alerts(10)
    prompt = build_ai_context(question, devices, alerts)

    provider_error = ""
    try:
        answer = ask_gemini(prompt)
        if answer:
            return jsonify({"answer": answer, "provider": "gemini"})
    except requests.exceptions.RequestException as error:
        provider_error = str(error)
        print(f"Gemini API error: {error}")
    except (KeyError, IndexError, TypeError) as error:
        provider_error = str(error)
        print(f"Gemini response parse error: {error}")

    maintenance_message = "AI Gemini hiện đang bảo trì hoặc bị giới hạn quota. Hệ thống chuyển sang phân tích nội bộ tạm thời. "
    return jsonify({"answer": maintenance_message + fallback_ai_answer(question, devices, alerts), "provider": "maintenance"})


@app.route("/api/server-info", methods=["GET"])
def api_server_info():
    disk = shutil.disk_usage(os.path.abspath(os.sep))
    load_average = os.getloadavg()[0] if hasattr(os, "getloadavg") else None
    memory = None
    cpu_percent = None
    temperature = None

    try:
        import psutil

        memory_info = psutil.virtual_memory()
        memory = {
            "total_gb": round(memory_info.total / (1024**3), 2),
            "used_gb": round(memory_info.used / (1024**3), 2),
            "percent": memory_info.percent,
        }
        cpu_percent = psutil.cpu_percent(interval=0.1)
        temperatures = psutil.sensors_temperatures() if hasattr(psutil, "sensors_temperatures") else {}
        for entries in temperatures.values():
            if entries:
                temperature = entries[0].current
                break
    except Exception:
        pass

    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except OSError:
        local_ip = "N/A"

    return jsonify(
        {
            "cpu": {
                "percent": cpu_percent,
                "cores": os.cpu_count(),
                "load_average": load_average,
                "processor": platform.processor() or "N/A",
            },
            "ram": memory,
            "disk": {
                "total_gb": round(disk.total / (1024**3), 2),
                "used_gb": round(disk.used / (1024**3), 2),
                "free_gb": round(disk.free / (1024**3), 2),
                "percent": round((disk.used / disk.total) * 100, 2),
            },
            "temperature": temperature,
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "architecture": platform.machine(),
            "hostname": hostname,
            "local_ip": local_ip,
            "python_version": sys.version.split()[0],
            "process_id": os.getpid(),
            "backend_cwd": os.getcwd(),
            "timestamp": datetime.now().strftime(TIME_FORMAT),
        }
    )


@app.route("/api/dataset-analysis", methods=["GET"])
def api_dataset_analysis():
    return jsonify(analyze_dataset())


@app.route("/api/sensor-data", methods=["GET"])
def api_get_sensor_data():
    return jsonify(get_latest_sensor_data(50))


@app.route("/api/alerts", methods=["GET"])
def api_get_alerts():
    return jsonify(get_valid_alerts(50))


@app.route("/api/alerts", methods=["DELETE"])
def api_clear_alerts():
    if not clear_alerts():
        return jsonify({"status": "error", "message": "Không thể xóa log"}), 500
    return jsonify({"status": "success", "message": "Đã xóa log"})


def calculate_device_risk(device, alerts):
    device_alerts = [alert for alert in alerts if alert.get("device_id") == device.get("device_id")]
    severity_score = {"GOOD": 0, "LOW": 5, "MEDIUM": 12, "HIGH": 22, "CRITICAL": 35}
    score = sum(severity_score.get(str(alert.get("severity", "LOW")).upper(), 5) for alert in device_alerts[:8])
    status = str(device.get("status", "offline")).lower()
    if status in BLOCKED_STATUSES or device.get("mitigation_status") == "ACTIVE":
        score += 35
    elif status == "offline":
        score += 18
    ping = device.get("ping_ms")
    if isinstance(ping, int) and ping > 120:
        score += 10
    score = min(score, 100)
    if score >= 75:
        level = "Critical"
    elif score >= 45:
        level = "High"
    elif score >= 20:
        level = "Medium"
    else:
        level = "Low"
    return {"device_id": device.get("device_id"), "device_name": device.get("device_name"), "score": score, "level": level, "status": status}


def map_owasp_category(alert_type):
    mapping = {
        "AUTH_FAILED": "I1 Weak/Guessable Credentials",
        "DEVICE_ID_SPOOFING": "I3 Insecure Ecosystem Interfaces",
        "UNKNOWN_DEVICE": "I8 Lack of Device Management",
        "INVALID_DATA": "I3 Insecure Ecosystem Interfaces",
        "ABNORMAL_VALUE": "I7 Insecure Data Transfer/Storage",
        "FIRMWARE_TAMPERING": "I4 Lack of Secure Update Mechanism",
        "SPAM_TRAFFIC": "I2 Insecure Network Services",
        "HIGH_TEMPERATURE": "I8 Lack of Device Management",
        "HIGH_HUMIDITY": "I8 Lack of Device Management",
        "BLOCKED_DEVICE_TRAFFIC": "I8 Lack of Device Management",
    }
    return mapping.get(alert_type, "Monitoring / Operations")


@app.route("/api/lab-insights", methods=["GET"])
def api_lab_insights():
    devices = get_valid_devices()
    alerts = get_valid_alerts(1000000)
    risks = [calculate_device_risk(device, alerts) for device in devices]
    critical_count = len([risk for risk in risks if risk["level"] == "Critical"])
    mitigated_count = len([device for device in devices if device.get("mitigation_status") == "ACTIVE" or device.get("status") in BLOCKED_STATUSES])
    detected_count = len([alert for alert in alerts if alert.get("alert_type") in MITIGATION_POLICIES])
    mitigation_count = len([alert for alert in alerts if alert.get("alert_type") == "MITIGATION_APPLIED"])
    score = max(0, min(100, 70 + mitigation_count * 4 - critical_count * 8))
    owasp_counts = {}
    for alert in alerts[:100]:
        category = map_owasp_category(alert.get("alert_type"))
        owasp_counts[category] = owasp_counts.get(category, 0) + 1
    playbooks = [
        {"title": "Auth/Key Incident", "steps": ["Cô lập thiết bị", "Rotate API key", "Kiểm tra IP nguồn", "Release sau khi xác minh"]},
        {"title": "Spoofing Incident", "steps": ["Block device ID/API key pair", "So khớp inventory", "Kiểm tra log truy cập", "Re-enroll thiết bị"]},
        {"title": "Firmware Tampering", "steps": ["Block thiết bị", "Kiểm tra checksum", "Reflash firmware", "Xác thực secure boot"]},
        {"title": "DoS/Spam", "steps": ["Rate limit", "Cô lập nguồn", "Theo dõi request burst", "Mở lại khi traffic ổn định"]},
    ]
    return jsonify({"risks": risks, "owasp_counts": owasp_counts, "scoreboard": {"lab_score": score, "detected": detected_count, "mitigated": mitigation_count, "active_mitigations": mitigated_count}, "playbooks": playbooks})


@app.route("/api/summary", methods=["GET"])
def api_get_summary():
    devices = get_valid_devices()
    alerts = get_valid_alerts(1000000)
    total_devices = len(devices)
    online_devices = len([device for device in devices if device.get("status") == "online"])
    offline_devices = total_devices - online_devices

    return jsonify(
        {
            "total_devices": total_devices,
            "online_devices": online_devices,
            "offline_devices": offline_devices,
            "total_alerts": len(alerts),
        }
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
