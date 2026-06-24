import csv
import os
from collections import Counter

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATASET_CANDIDATES = [
    os.path.join(BASE_DIR, "botnet_prediction_result.csv"),
    os.path.join(BASE_DIR, "botnet_alerts.csv"),
]

FEATURE_CATALOG = {
    "Dur": {"group": "Traffic timing", "meaning": "Thời lượng phiên/kết nối", "iot_usage": "Phát hiện phiên bất thường, DoS, beaconing"},
    "Proto": {"group": "Protocol", "meaning": "Giao thức mạng đã mã hóa số", "iot_usage": "Tách traffic TCP/UDP/ICMP hoặc giao thức gateway"},
    "Sport": {"group": "Port", "meaning": "Source port", "iot_usage": "Nhận diện thiết bị/luồng phát sinh bất thường"},
    "Dport": {"group": "Port", "meaning": "Destination port", "iot_usage": "Phát hiện truy cập dịch vụ lạ trên controller"},
    "State": {"group": "Connection state", "meaning": "Trạng thái kết nối", "iot_usage": "Phát hiện session lỗi, scan, brute force"},
    "TotPkts": {"group": "Volume", "meaning": "Tổng số packet", "iot_usage": "Phát hiện spam/DoS hoặc traffic tăng đột biến"},
    "TotBytes": {"group": "Volume", "meaning": "Tổng byte truyền", "iot_usage": "Giám sát băng thông và exfiltration"},
    "SrcBytes": {"group": "Volume", "meaning": "Byte từ nguồn", "iot_usage": "Phân biệt thiết bị gửi dữ liệu bất thường"},
    "Dir": {"group": "Direction", "meaning": "Hướng kết nối", "iot_usage": "Xác định thiết bị gọi controller hay bị truy cập ngược"},
    "prediction_label": {"group": "Label", "meaning": "Nhãn dự đoán Normal/Botnet", "iot_usage": "Đánh giá kết quả IDS"},
    "botnet_probability": {"group": "Risk", "meaning": "Xác suất botnet", "iot_usage": "Tính risk score và mức cảnh báo"},
    "severity": {"group": "Risk", "meaning": "Mức độ nghiêm trọng", "iot_usage": "Ưu tiên phản ứng SOC/IPS"},
    "target": {"group": "Ground truth", "meaning": "Nhãn thật", "iot_usage": "Đánh giá accuracy/recall nếu có"},
    "prediction": {"group": "Prediction", "meaning": "Nhãn dự đoán dạng số", "iot_usage": "So sánh với ground truth"},
}


def resolve_dataset_path():
    for path in DATASET_CANDIDATES:
        if os.path.exists(path):
            return path
    return None


def safe_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def analyze_dataset(limit=5000):
    path = resolve_dataset_path()
    if path is None:
        return {"available": False, "message": "Không tìm thấy CSV dataset"}

    rows = []
    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        fieldnames = reader.fieldnames or []
        for index, row in enumerate(reader):
            if index >= limit:
                break
            rows.append(row)

    label_counter = Counter(row.get("prediction_label", "Unknown") for row in rows)
    severity_counter = Counter(row.get("severity", "N/A") for row in rows if row.get("severity"))
    protocol_counter = Counter(row.get("Proto", "N/A") for row in rows)
    dport_counter = Counter(row.get("Dport", "N/A") for row in rows)
    probabilities = [safe_float(row.get("botnet_probability")) for row in rows if row.get("botnet_probability") not in (None, "")]
    avg_probability = round(sum(probabilities) / len(probabilities), 4) if probabilities else 0

    selected_features = []
    for name in fieldnames:
        if name in FEATURE_CATALOG:
            values = [row.get(name, "") for row in rows]
            numeric_values = [safe_float(value, None) for value in values if value not in (None, "")]
            numeric_values = [value for value in numeric_values if value is not None]
            selected_features.append(
                {
                    "name": name,
                    "group": FEATURE_CATALOG[name]["group"],
                    "meaning": FEATURE_CATALOG[name]["meaning"],
                    "iot_usage": FEATURE_CATALOG[name]["iot_usage"],
                    "non_empty": len([value for value in values if value not in (None, "")]),
                    "min": round(min(numeric_values), 4) if numeric_values else None,
                    "max": round(max(numeric_values), 4) if numeric_values else None,
                    "avg": round(sum(numeric_values) / len(numeric_values), 4) if numeric_values else None,
                }
            )

    target_available = "target" in fieldnames and "prediction" in fieldnames
    metrics = None
    if target_available:
        tp = fp = tn = fn = 0
        for row in rows:
            target = str(row.get("target"))
            prediction = str(row.get("prediction"))
            if target == "1" and prediction == "1":
                tp += 1
            elif target == "0" and prediction == "1":
                fp += 1
            elif target == "0" and prediction == "0":
                tn += 1
            elif target == "1" and prediction == "0":
                fn += 1
        total = tp + fp + tn + fn
        accuracy = (tp + tn) / total if total else 0
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
        metrics = {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }

    recommendations = [
        "Dùng Dur, TotPkts, TotBytes, SrcBytes để phát hiện DoS/spam traffic trong dashboard realtime.",
        "Dùng Dport, Sport, Proto để nhận diện truy cập dịch vụ bất thường vào controller/gateway.",
        "Dùng botnet_probability để chuyển đổi thành risk score cho từng thiết bị hoặc phiên kết nối.",
        "Dùng prediction_label/severity để sinh alert và áp dụng mitigation giống IDS/IPS hiện tại.",
    ]

    return {
        "available": True,
        "file": os.path.basename(path),
        "path": path,
        "rows": len(rows),
        "columns": fieldnames,
        "selected_features": selected_features,
        "label_distribution": dict(label_counter),
        "severity_distribution": dict(severity_counter),
        "protocol_distribution": dict(protocol_counter.most_common(8)),
        "top_destination_ports": dict(dport_counter.most_common(8)),
        "avg_botnet_probability": avg_probability,
        "metrics": metrics,
        "recommendations": recommendations,
    }
