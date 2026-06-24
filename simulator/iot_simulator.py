import random
import time
from datetime import datetime

import requests

API_URL = "http://localhost:8000/api/iot-data"
SEND_INTERVAL = 3

DEVICE_PROFILES = [
    ("iot_01", "KMA-LAB Temperature Node 01", "192.168.10.21", "Wi-Fi 2.4GHz"),
    ("iot_02", "KMA-LAB Humidity Node 02", "192.168.10.22", "Wi-Fi 2.4GHz"),
    ("iot_03", "KMA-LAB PIR Motion Sensor 03", "192.168.10.23", "Zigbee Gateway"),
    ("iot_04", "KMA-LAB Edge Gateway 04", "192.168.10.1", "Ethernet LAN"),
    ("iot_05", "KMA-LAB Camera Sensor 05", "192.168.10.25", "Wi-Fi 5GHz"),
    ("iot_06", "KMA-LAB Smoke Detector 06", "192.168.10.26", "LoRaWAN"),
    ("iot_07", "KMA-LAB Smart Door Lock 07", "192.168.10.27", "BLE Mesh"),
    ("iot_08", "KMA-LAB Light Controller 08", "192.168.10.28", "Zigbee Gateway"),
    ("iot_09", "KMA-LAB Air Quality Node 09", "192.168.10.29", "Wi-Fi 2.4GHz"),
    ("iot_10", "KMA-LAB Water Leak Sensor 10", "192.168.10.30", "LoRaWAN"),
]

DEVICES = [
    {
        "device_id": device_id,
        "device_name": device_name,
        "api_key": f"KEY_IOT_{device_id[-2:]}_123",
        "ip_address": ip_address,
        "connection_type": connection_type,
    }
    for device_id, device_name, ip_address, connection_type in DEVICE_PROFILES
]


def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def simulate_ping_ms(device):
    connection_type = device.get("connection_type", "HTTP/API")
    ranges = {
        "Ethernet LAN": (1, 8),
        "Wi-Fi 5GHz": (6, 24),
        "Wi-Fi 2.4GHz": (12, 45),
        "Zigbee Gateway": (28, 90),
        "BLE Mesh": (18, 70),
        "LoRaWAN": (80, 240),
    }
    min_ping, max_ping = ranges.get(connection_type, (15, 120))
    return random.randint(min_ping, max_ping)


def create_normal_payload(device):
    return {
        "device_id": device["device_id"],
        "device_name": device["device_name"],
        "api_key": device.get("api_key", ""),
        "ip_address": device.get("ip_address", "127.0.0.1"),
        "ping_ms": simulate_ping_ms(device),
        "connection_type": device.get("connection_type", "HTTP/API"),
        "temperature": round(random.uniform(25, 35), 2),
        "humidity": round(random.uniform(55, 80), 2),
        "motion": random.randint(0, 1),
        "timestamp": current_time(),
    }


def send_data(payload):
    try:
        response = requests.post(API_URL, json=payload, timeout=5)
        safe_payload = payload.copy()
        if "api_key" in safe_payload:
            safe_payload["api_key"] = "***"
        print("\nDữ liệu đã gửi:", safe_payload)
        print("Response từ backend:", response.status_code, response.text)

        try:
            result = response.json()
            alerts = result.get("alerts", [])
            if alerts:
                print("Cảnh báo từ backend:")
                for alert in alerts:
                    print(f"- [{alert.get('severity')}] {alert.get('alert_type')}: {alert.get('message')}")
        except ValueError:
            print("Backend không trả về JSON hợp lệ")
    except requests.exceptions.ConnectionError:
        print("Không kết nối được backend. Hãy chạy Flask tại http://localhost:8000 trước.")
    except requests.exceptions.RequestException as error:
        print(f"Lỗi khi gửi dữ liệu: {error}")


def run_normal_data():
    while True:
        for device in DEVICES:
            send_data(create_normal_payload(device))
        time.sleep(SEND_INTERVAL)


def run_high_temperature_attack():
    while True:
        for device in DEVICES:
            payload = create_normal_payload(device)
            if device["device_id"] == "iot_02":
                payload["temperature"] = 60
            send_data(payload)
        time.sleep(SEND_INTERVAL)


def run_high_humidity_anomaly():
    while True:
        for device in DEVICES:
            payload = create_normal_payload(device)
            if device["device_id"] == "iot_03":
                payload["humidity"] = 95
            send_data(payload)
        time.sleep(SEND_INTERVAL)


def run_unknown_device_attack():
    while True:
        for device in DEVICES:
            send_data(create_normal_payload(device))

        unknown_device = {
            "device_id": "unknown_99",
            "device_name": "Rogue Unknown Node 99",
            "api_key": "INVALID_KEY_99",
            "ip_address": "192.168.10.199",
            "connection_type": "Unknown Wi-Fi",
        }
        send_data(create_normal_payload(unknown_device))
        time.sleep(SEND_INTERVAL)


def run_spam_data_attack():
    spam_device = DEVICES[3]
    while True:
        print("\nSpam data attack: iot_04 gửi liên tục 20 request")
        for _ in range(20):
            send_data(create_normal_payload(spam_device))
            time.sleep(0.1)
        time.sleep(SEND_INTERVAL)


def run_invalid_data_attack():
    while True:
        invalid_payloads = [
            {
                "device_id": "iot_01",
                "device_name": "Temperature Sensor 01",
                "api_key": "KEY_IOT_01_123",
                "humidity": round(random.uniform(55, 80), 2),
                "motion": random.randint(0, 1),
                "timestamp": current_time(),
            },
            {
                "device_id": "iot_02",
                "device_name": "Humidity Sensor 02",
                "api_key": "KEY_IOT_02_123",
                "temperature": round(random.uniform(25, 35), 2),
                "motion": random.randint(0, 1),
                "timestamp": current_time(),
            },
        ]

        for payload in invalid_payloads:
            send_data(payload)
        time.sleep(SEND_INTERVAL)


def run_auth_failed_attack():
    while True:
        missing_key_payload = create_normal_payload(DEVICES[0])
        missing_key_payload.pop("api_key")
        send_data(missing_key_payload)

        wrong_key_payload = create_normal_payload(DEVICES[1])
        wrong_key_payload["api_key"] = "WRONG_API_KEY"
        send_data(wrong_key_payload)
        time.sleep(SEND_INTERVAL)


def run_device_id_spoofing_attack():
    while True:
        spoof_payload = create_normal_payload(DEVICES[0])
        spoof_payload["device_id"] = "iot_02"
        spoof_payload["device_name"] = "Spoofed Device"
        spoof_payload["api_key"] = "KEY_IOT_01_123"
        send_data(spoof_payload)
        time.sleep(SEND_INTERVAL)


def show_menu():
    print("\n===== IoT Simulator Demo Menu =====")
    print("1 - Normal data")
    print("2 - High temperature attack")
    print("3 - High humidity anomaly")
    print("4 - Unknown device attack")
    print("5 - Spam data attack")
    print("6 - Invalid data attack")
    print("7 - Auth failed attack")
    print("8 - Device ID spoofing attack")
    print("0 - Exit")


def main():
    scenarios = {
        "1": run_normal_data,
        "2": run_high_temperature_attack,
        "3": run_high_humidity_anomaly,
        "4": run_unknown_device_attack,
        "5": run_spam_data_attack,
        "6": run_invalid_data_attack,
        "7": run_auth_failed_attack,
        "8": run_device_id_spoofing_attack,
    }

    show_menu()
    choice = input("Chọn kịch bản demo: ").strip()

    if choice == "0":
        print("Đã thoát simulator")
        return

    scenario = scenarios.get(choice)
    if scenario is None:
        print("Lựa chọn không hợp lệ")
        return

    try:
        scenario()
    except KeyboardInterrupt:
        print("\nĐã dừng simulator")


if __name__ == "__main__":
    main()
