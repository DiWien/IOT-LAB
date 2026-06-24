VALID_DEVICE_KEYS = {
    f"iot_{index:02d}": f"KEY_IOT_{index:02d}_123" for index in range(1, 11)
}

VALID_DEVICES = set(VALID_DEVICE_KEYS.keys())
REQUIRED_FIELDS = {"device_id", "temperature", "humidity", "motion", "timestamp"}


def create_alert(device_id, alert_type, severity, message, timestamp):
    return {
        "device_id": device_id,
        "alert_type": alert_type,
        "severity": severity,
        "message": message,
        "timestamp": timestamp,
    }


def authenticate_device(data):
    device_id = data.get("device_id", "UNKNOWN")
    api_key = data.get("api_key")
    timestamp = data.get("timestamp")

    if not api_key:
        return False, create_alert(
            device_id,
            "AUTH_FAILED",
            "HIGH",
            "Thiếu API Key xác thực thiết bị",
            timestamp,
        )

    expected_key = VALID_DEVICE_KEYS.get(device_id)
    if expected_key is None:
        if api_key in VALID_DEVICE_KEYS.values():
            return False, create_alert(
                device_id,
                "DEVICE_ID_SPOOFING",
                "CRITICAL",
                "Device ID không khớp với API Key được cấp",
                timestamp,
            )
        return False, create_alert(
            device_id,
            "AUTH_FAILED",
            "HIGH",
            "API Key không hợp lệ hoặc thiết bị chưa được cấp quyền",
            timestamp,
        )

    if api_key != expected_key:
        if api_key in VALID_DEVICE_KEYS.values():
            return False, create_alert(
                device_id,
                "DEVICE_ID_SPOOFING",
                "CRITICAL",
                "Device ID không khớp với API Key được cấp",
                timestamp,
            )
        return False, create_alert(
            device_id,
            "AUTH_FAILED",
            "HIGH",
            "API Key xác thực thiết bị không đúng",
            timestamp,
        )

    return True, None


def analyze_sensor_data(data):
    alerts = []
    device_id = data.get("device_id", "UNKNOWN")
    timestamp = data.get("timestamp")

    auth_valid, auth_alert = authenticate_device(data)
    if auth_alert:
        alerts.append(auth_alert)

    # Rule 4: Kiểm tra dữ liệu bắt buộc có bị thiếu hay không.
    missing_fields = [field for field in REQUIRED_FIELDS if field not in data]
    if missing_fields:
        alerts.append(
            create_alert(
                device_id,
                "INVALID_DATA",
                "HIGH",
                "Dữ liệu gửi lên không hợp lệ hoặc thiếu trường",
                timestamp,
            )
        )
        return alerts

    temperature = data.get("temperature")
    humidity = data.get("humidity")

    # Rule 1: Phát hiện thiết bị không nằm trong danh sách hợp lệ.
    if device_id not in VALID_DEVICES:
        alerts.append(
            create_alert(
                device_id,
                "UNKNOWN_DEVICE",
                "CRITICAL",
                "Phát hiện thiết bị lạ gửi dữ liệu vào hệ thống",
                timestamp,
            )
        )

    # Rule 5: Phát hiện giá trị nhiệt độ nằm ngoài khoảng vật lý hợp lý.
    if temperature < -10 or temperature > 100:
        alerts.append(
            create_alert(
                device_id,
                "ABNORMAL_VALUE",
                "HIGH",
                "Giá trị nhiệt độ bất thường",
                timestamp,
            )
        )
    # Rule 2: Phát hiện nhiệt độ vượt ngưỡng an toàn.
    elif temperature > 45:
        alerts.append(
            create_alert(
                device_id,
                "HIGH_TEMPERATURE",
                "HIGH",
                "Nhiệt độ vượt ngưỡng an toàn",
                timestamp,
            )
        )

    # Rule 6: Phát hiện giá trị độ ẩm nằm ngoài khoảng 0-100%.
    if humidity < 0 or humidity > 100:
        alerts.append(
            create_alert(
                device_id,
                "ABNORMAL_VALUE",
                "HIGH",
                "Giá trị độ ẩm bất thường",
                timestamp,
            )
        )
    # Rule 3: Phát hiện độ ẩm vượt ngưỡng cho phép.
    elif humidity > 90:
        alerts.append(
            create_alert(
                device_id,
                "HIGH_HUMIDITY",
                "MEDIUM",
                "Độ ẩm vượt ngưỡng cho phép",
                timestamp,
            )
        )

    return alerts


if __name__ == "__main__":
    test_samples = [
        {
            "device_id": "iot_01",
            "api_key": "KEY_IOT_01_123",
            "temperature": 30,
            "humidity": 70,
            "motion": 1,
            "timestamp": "2026-06-23 10:00:00",
        },
        {
            "device_id": "iot_01",
            "temperature": 30,
            "humidity": 70,
            "motion": 1,
            "timestamp": "2026-06-23 10:01:00",
        },
        {
            "device_id": "iot_01",
            "api_key": "KEY_IOT_02_123",
            "temperature": 30,
            "humidity": 70,
            "motion": 1,
            "timestamp": "2026-06-23 10:02:00",
        },
    ]

    for sample in test_samples:
        print("Input:", sample)
        print("Alerts:", analyze_sensor_data(sample))
        print("-" * 60)
