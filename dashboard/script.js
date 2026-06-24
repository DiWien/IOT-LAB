const API_BASE_URL = "http://localhost:8000";
const REFRESH_INTERVAL = 3000;
const SERVER_INFO_INTERVAL = 4000;
const CHART_LIMIT = 50;

let sensorChart = null;
let riskChart = null;
let owaspChart = null;
let datasetLabelChart = null;
let datasetPortChart = null;
let previousDeviceStatuses = new Map();
let autoDemoTimer = null;
let pendingAttackScenario = null;

const ATTACK_SCENARIOS = {
    "unknown-device": ["Recon: thiết bị lạ quét controller", "Access attempt: gửi payload không nằm trong inventory", "IDS detect: UNKNOWN_DEVICE", "IPS action: cô lập VLAN và chặn IP nguồn", "Verify: log cảnh báo và thiết bị liên quan chuyển quarantined"],
    "invalid-api-key": ["Credential abuse: dùng API key sai/đánh cắp", "Controller xác thực request", "IDS detect: AUTH_FAILED", "IPS action: khóa phiên và yêu cầu rotate key", "Verify: traffic tiếp theo bị từ chối"],
    spoofing: ["Identity spoofing: dùng API key của thiết bị khác", "Controller so khớp Device ID/API key", "IDS detect: DEVICE_ID_SPOOFING", "IPS action: chặn cặp định danh giả mạo", "Verify: iot_03 chuyển blocked và dữ liệu không vào chart"],
    spam: ["DoS simulation: gửi request dồn dập", "Controller ghi nhận request burst", "IDS detect: SPAM_TRAFFIC", "IPS action: rate-limit và tách thiết bị khỏi controller", "Verify: log mitigation applied"],
    "invalid-data": ["Tamper payload: thiếu trường sensor bắt buộc", "Validator kiểm tra schema", "IDS detect: INVALID_DATA", "IPS action: cách ly nguồn dữ liệu lỗi", "Verify: payload không được tin cậy"],
    "abnormal-value": ["Data tampering: gửi giá trị vượt giới hạn vật lý", "Analyzer kiểm tra sanity range", "IDS detect: ABNORMAL_VALUE", "IPS action: quarantine telemetry", "Verify: dashboard ghi rủi ro dữ liệu"],
    "high-temperature": ["Safety attack: bơm nhiệt độ cao", "Analyzer so ngưỡng an toàn", "IDS detect: HIGH_TEMPERATURE", "IPS action: safety shutdown/quarantine", "Verify: log hướng xử lý phần cứng"],
    "high-humidity": ["Environment anomaly: độ ẩm vượt ngưỡng", "Analyzer kiểm tra sensor humidity", "IDS detect: HIGH_HUMIDITY", "IPS action: giám sát hạn chế và kiểm tra môi trường", "Verify: cảnh báo mức medium/high"],
    offline: ["Availability incident: thiết bị mất kết nối", "Controller kiểm tra last_seen", "IDS detect: DEVICE_OFFLINE", "Response: đánh dấu offline và ghi log", "Verify: tổng offline/quarantine thay đổi"],
    firmware: ["Firmware tampering: mô phỏng checksum bất thường", "Controller nhận telemetry nghi vấn", "IDS detect: FIRMWARE_TAMPERING", "IPS action: khóa thiết bị và yêu cầu reflash", "Verify: thiết bị bị blocked"],
    all: ["Chuẩn bị chạy toàn bộ kịch bản", "Thực thi tuần tự các attack vector", "IDS sinh alert theo từng rule", "IPS áp dụng mitigation tương ứng", "Tổng hợp impact lên dashboard và log"],
};

async function fetchJson(endpoint, options = {}) {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, options);
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.message || `HTTP ${response.status} when calling ${endpoint}`);
    }
    return data;
}

function formatSeverity(severity) {
    const value = String(severity || "LOW").toUpperCase();
    const className = `severity severity-${value.toLowerCase()}`;
    return `<span class="${className}">${value}</span>`;
}

function formatStatus(status) {
    const value = String(status || "offline").toLowerCase();
    const labels = {
        online: "ON",
        offline: "OFF",
        blocked: "BLOCKED",
        quarantined: "QUARANTINED",
    };
    return `<span class="status status-${value}">${labels[value] || value.toUpperCase()}</span>`;
}

function formatMotion(motion) {
    return Number(motion) === 1 ? "Detected" : "None";
}

function updateSummary(summary) {
    document.getElementById("totalDevices").textContent = summary.total_devices || 0;
    document.getElementById("onlineDevices").textContent = summary.online_devices || 0;
    document.getElementById("offlineDevices").textContent = summary.offline_devices || 0;
    document.getElementById("totalAlerts").textContent = summary.total_alerts || 0;
}

function formatPing(pingMs, status) {
    const value = Number(pingMs);
    if (String(status || "offline").toLowerCase() !== "online" || Number.isNaN(value)) {
        return `<span class="ping-badge ping-offline">N/A</span>`;
    }
    const level = value <= 30 ? "good" : value <= 100 ? "medium" : "high";
    return `<span class="ping-badge ping-${level}">${value} ms</span>`;
}

function renderDevices(devices) {
    const tbody = document.getElementById("deviceTableBody");
    if (!devices.length) {
        tbody.innerHTML = `<tr><td colspan="8">No devices found</td></tr>`;
        return;
    }

    tbody.innerHTML = devices.map(device => {
        const status = String(device.status || "offline").toLowerCase();
        const isMitigated = device.mitigation_status === "ACTIVE" || ["blocked", "quarantined"].includes(status);
        const nextStatus = status === "online" ? "offline" : "online";
        const buttonLabel = isMitigated ? "Release" : status === "online" ? "Turn Off" : "Turn On";
        const buttonClass = isMitigated ? "warning" : status === "online" ? "danger" : "success";
        const deviceName = device.device_name || "N/A";
        const ipAddress = device.ip_address || "N/A";
        const connectionType = device.connection_type || "HTTP/API";
        const connectionLabel = status === "online" ? "Connected to controller" : isMitigated ? "Traffic blocked by IDS/IPS" : "Disconnected from controller";
        const mitigationReason = device.mitigation_reason || "No active mitigation";
        const mitigationAction = device.mitigation_action || "Normal monitoring";

        return `
            <tr class="${isMitigated ? "mitigated-row" : ""}">
                <td><span class="device-id-chip">${device.device_id || "N/A"}</span></td>
                <td>
                    <div class="device-name-cell">
                        <strong>${deviceName}</strong>
                        <small>${connectionLabel}</small>
                    </div>
                </td>
                <td>
                    <div class="network-cell">
                        <strong>${ipAddress}</strong>
                        <small>${connectionType}</small>
                    </div>
                </td>
                <td>${formatPing(device.ping_ms, status)}</td>
                <td>${formatStatus(device.status)}</td>
                <td>
                    <div class="mitigation-cell ${isMitigated ? "active" : "normal"}">
                        <strong>${mitigationReason}</strong>
                        <small>${mitigationAction}</small>
                    </div>
                </td>
                <td>${device.last_seen || "N/A"}</td>
                <td><button class="action-button ${buttonClass}" data-device-id="${device.device_id}" data-status="${isMitigated ? "online" : nextStatus}">${buttonLabel}</button></td>
            </tr>
        `;
    }).join("");
}

function showToast(title, message, type = "info") {
    const container = document.getElementById("toastContainer");
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.innerHTML = `<strong>${title}</strong><span>${message}</span>`;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4500);
}

function detectDeviceStatusChanges(devices) {
    devices.forEach(device => {
        const deviceId = device.device_id;
        const status = String(device.status || "offline").toLowerCase();
        const previousStatus = previousDeviceStatuses.get(deviceId);
        if (previousStatus && previousStatus !== status) {
            showToast(
                status === "online" ? "Thiết bị đã bật" : "Thiết bị đã tắt",
                `${deviceId} - ${device.device_name || "N/A"} đang ${status === "online" ? "ON" : "OFF"}`,
                status === "online" ? "success" : "danger",
            );
        }
        previousDeviceStatuses.set(deviceId, status);
    });
}

function renderSensorData(sensorData) {
    const tbody = document.getElementById("sensorDataTableBody");
    if (!sensorData.length) {
        tbody.innerHTML = `<tr><td colspan="5">No sensor data found</td></tr>`;
        return;
    }

    tbody.innerHTML = sensorData.map(item => `
        <tr>
            <td>${item.device_id || "N/A"}</td>
            <td>${item.temperature ?? "N/A"} °C</td>
            <td>${item.humidity ?? "N/A"} %</td>
            <td>${formatMotion(item.motion)}</td>
            <td>${item.timestamp || "N/A"}</td>
        </tr>
    `).join("");
}

function renderAlerts(alerts) {
    const tbody = document.getElementById("alertsTableBody");
    if (!alerts.length) {
        tbody.innerHTML = `<tr><td colspan="5">No security alerts</td></tr>`;
        return;
    }

    tbody.innerHTML = alerts.map(alert => `
        <tr>
            <td>${alert.timestamp || "N/A"}</td>
            <td>${alert.device_id || "N/A"}</td>
            <td>${alert.alert_type || "N/A"}</td>
            <td>${formatSeverity(alert.severity)}</td>
            <td>${alert.message || "N/A"}</td>
        </tr>
    `).join("");
}

function initChart() {
    const ctx = document.getElementById("sensorChart");
    sensorChart = new Chart(ctx, {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label: "Temperature",
                    data: [],
                    borderColor: "#ef4444",
                    backgroundColor: "rgba(239, 68, 68, 0.12)",
                    tension: 0.35,
                    fill: true,
                },
                {
                    label: "Humidity",
                    data: [],
                    borderColor: "#38bdf8",
                    backgroundColor: "rgba(56, 189, 248, 0.12)",
                    tension: 0.35,
                    fill: true,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: "#e5e7eb" },
                },
            },
            scales: {
                x: {
                    ticks: { color: "#94a3b8", maxRotation: 45, minRotation: 0 },
                    grid: { color: "rgba(51, 65, 85, 0.65)" },
                },
                y: {
                    ticks: { color: "#94a3b8" },
                    grid: { color: "rgba(51, 65, 85, 0.65)" },
                },
            },
        },
    });
}

function initInsightCharts() {
    riskChart = new Chart(document.getElementById("riskChart"), {
        type: "bar",
        data: { labels: [], datasets: [{ label: "Risk Score", data: [], backgroundColor: "rgba(239, 68, 68, 0.55)", borderColor: "#ef4444", borderWidth: 1 }] },
        options: { responsive: true, maintainAspectRatio: false, scales: { x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(51, 65, 85, 0.45)" } }, y: { min: 0, max: 100, ticks: { color: "#94a3b8" }, grid: { color: "rgba(51, 65, 85, 0.45)" } } }, plugins: { legend: { labels: { color: "#e5e7eb" } } } },
    });
    owaspChart = new Chart(document.getElementById("owaspChart"), {
        type: "doughnut",
        data: { labels: [], datasets: [{ data: [], backgroundColor: ["#ef4444", "#f97316", "#eab308", "#38bdf8", "#22c55e", "#a855f7"] }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: "#e5e7eb" } } } },
    });
    datasetLabelChart = new Chart(document.getElementById("datasetLabelChart"), {
        type: "pie",
        data: { labels: [], datasets: [{ data: [], backgroundColor: ["#22c55e", "#ef4444", "#eab308"] }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: "#e5e7eb" } } } },
    });
    datasetPortChart = new Chart(document.getElementById("datasetPortChart"), {
        type: "bar",
        data: { labels: [], datasets: [{ label: "Count", data: [], backgroundColor: "rgba(56, 189, 248, 0.55)", borderColor: "#38bdf8", borderWidth: 1 }] },
        options: { responsive: true, maintainAspectRatio: false, scales: { x: { ticks: { color: "#94a3b8" } }, y: { ticks: { color: "#94a3b8" } } }, plugins: { legend: { labels: { color: "#e5e7eb" } } } },
    });
}

function updateChart(sensorData) {
    const latestData = sensorData.slice(0, CHART_LIMIT).reverse();
    sensorChart.data.labels = latestData.map(item => item.timestamp || "N/A");
    sensorChart.data.datasets[0].data = latestData.map(item => Number(item.temperature || 0));
    sensorChart.data.datasets[1].data = latestData.map(item => Number(item.humidity || 0));
    sensorChart.update();
}

function updateClock() {
    const now = new Date();
    const time = now.toLocaleTimeString("vi-VN", { hour12: false });
    const date = now.toLocaleDateString("vi-VN", {
        weekday: "long",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
    });

    document.getElementById("liveClock").textContent = time;
    document.getElementById("largeClock").textContent = time;
    document.getElementById("largeDate").textContent = date;
}

function renderDatasetAnalysis(dataset) {
    if (!dataset.available) {
        document.getElementById("datasetSummary").textContent = dataset.message || "Dataset not available";
        return;
    }
    if (datasetLabelChart) {
        datasetLabelChart.data.labels = Object.keys(dataset.label_distribution || {});
        datasetLabelChart.data.datasets[0].data = Object.values(dataset.label_distribution || {});
        datasetLabelChart.update();
    }
    if (datasetPortChart) {
        datasetPortChart.data.labels = Object.keys(dataset.top_destination_ports || {});
        datasetPortChart.data.datasets[0].data = Object.values(dataset.top_destination_ports || {});
        datasetPortChart.update();
    }
    document.getElementById("datasetSummary").textContent = `File: ${dataset.file} | Rows analyzed: ${dataset.rows} | Avg botnet probability: ${dataset.avg_botnet_probability}`;
    document.getElementById("datasetFeatureTable").innerHTML = dataset.selected_features.map(feature => `
        <tr>
            <td>${feature.name}</td>
            <td>${feature.group}</td>
            <td>${feature.meaning}</td>
            <td>${feature.iot_usage}</td>
            <td>${feature.min ?? "N/A"}</td>
            <td>${feature.max ?? "N/A"}</td>
            <td>${feature.avg ?? "N/A"}</td>
        </tr>
    `).join("");
    const metrics = dataset.metrics;
    document.getElementById("datasetEvaluation").innerHTML = `
        <article class="playbook-card"><strong>Model Metrics</strong>${metrics ? `<span>Accuracy: ${metrics.accuracy}</span><span>Precision: ${metrics.precision}</span><span>Recall: ${metrics.recall}</span><span>F1: ${metrics.f1}</span>` : "<span>Dataset không có target/prediction để tính metrics</span>"}</article>
        <article class="playbook-card"><strong>Feature Recommendation</strong>${dataset.recommendations.map(item => `<span>${item}</span>`).join("")}</article>
    `;
}

function renderLabInsights(insights, devices) {
    if (riskChart) {
        riskChart.data.labels = insights.risks.map(item => item.device_id);
        riskChart.data.datasets[0].data = insights.risks.map(item => item.score);
        riskChart.update();
    }
    if (owaspChart) {
        owaspChart.data.labels = Object.keys(insights.owasp_counts || {});
        owaspChart.data.datasets[0].data = Object.values(insights.owasp_counts || {});
        owaspChart.update();
    }

    document.getElementById("riskRegister").innerHTML = insights.risks.map(item => `
        <article class="risk-card risk-${item.level.toLowerCase()}">
            <strong>${item.device_id}</strong>
            <span>${item.device_name || "N/A"}</span>
            <div class="risk-bar"><i style="width:${item.score}%"></i></div>
            <small>${item.level} / ${item.score}</small>
        </article>
    `).join("");

    const board = insights.scoreboard || {};
    document.getElementById("scoreboard").innerHTML = `
        <article><span>Lab Score</span><strong>${board.lab_score || 0}/100</strong></article>
        <article><span>Detected</span><strong>${board.detected || 0}</strong></article>
        <article><span>Mitigated</span><strong>${board.mitigated || 0}</strong></article>
        <article><span>Active Blocks</span><strong>${board.active_mitigations || 0}</strong></article>
    `;

    document.getElementById("playbookList").innerHTML = (insights.playbooks || []).map(playbook => `
        <article class="playbook-card"><strong>${playbook.title}</strong>${playbook.steps.map(step => `<span>${step}</span>`).join("")}</article>
    `).join("");

    const topRisks = insights.risks.filter(item => item.score > 0).sort((a, b) => b.score - a.score).slice(0, 5);
    const statusCounts = devices.reduce((counts, device) => {
        const status = String(device.status || "offline").toLowerCase();
        counts[status] = (counts[status] || 0) + 1;
        return counts;
    }, {});
    const grade = board.lab_score >= 90 ? "Xuất sắc" : board.lab_score >= 75 ? "Tốt" : board.lab_score >= 60 ? "Đạt" : "Cần cải thiện";
    const assessment = `Đánh giá: ${grade}. Hệ thống đã phát hiện ${board.detected || 0} sự kiện tấn công và áp dụng ${board.mitigated || 0} biện pháp giảm thiểu. ${board.active_mitigations ? `Hiện còn ${board.active_mitigations} thiết bị đang bị cô lập/chặn cần kiểm tra trước khi release.` : "Không còn thiết bị bị cô lập/chặn tại thời điểm báo cáo."}`;
    document.getElementById("assessmentBox").textContent = assessment;
    document.getElementById("incidentReport").textContent = [
        "BÁO CÁO ĐÁNH GIÁ LAB GIÁM SÁT AN TOÀN IOT",
        "================================================",
        `Thời gian lập báo cáo: ${new Date().toLocaleString("vi-VN")}`,
        "",
        "1. TỔNG QUAN HỆ THỐNG",
        `- Tổng thiết bị: ${devices.length}`,
        `- Trạng thái thiết bị: ${Object.entries(statusCounts).map(([key, value]) => `${key}=${value}`).join(", ") || "N/A"}`,
        `- Tổng log/alert đã phân tích: ${Object.values(insights.owasp_counts || {}).reduce((sum, value) => sum + value, 0)}`,
        "",
        "2. KẾT QUẢ PHÁT HIỆN VÀ PHẢN ỨNG",
        `- Số sự kiện tấn công phát hiện: ${board.detected || 0}`,
        `- Số lần áp dụng mitigation: ${board.mitigated || 0}`,
        `- Thiết bị đang block/quarantine: ${board.active_mitigations || 0}`,
        `- Điểm lab: ${board.lab_score || 0}/100 (${grade})`,
        "",
        "3. THIẾT BỊ RỦI RO CAO",
        ...(topRisks.length ? topRisks.map(item => `- ${item.device_id} | ${item.device_name || "N/A"} | ${item.level} | ${item.score}/100 | status=${item.status}`) : ["- Không có thiết bị rủi ro nổi bật"]),
        "",
        "4. MAPPING OWASP IOT",
        ...Object.entries(insights.owasp_counts || {}).map(([key, value]) => `- ${key}: ${value} log`),
        "",
        "5. PLAYBOOK KHUYẾN NGHỊ",
        ...(insights.playbooks || []).flatMap(playbook => [`- ${playbook.title}`, ...playbook.steps.map(step => `  + ${step}`)]),
        "",
        "6. ĐÁNH GIÁ CUỐI",
        assessment,
    ].join("\n");
}

function updateServerInfo(info) {
    const cpuPercent = info.cpu?.percent;
    document.getElementById("serverCpu").textContent = cpuPercent === null || cpuPercent === undefined ? "N/A" : `${cpuPercent}%`;
    document.getElementById("serverCpuDetail").textContent = `${info.cpu?.cores || "N/A"} cores`;

    if (info.ram) {
        document.getElementById("serverRam").textContent = `${info.ram.percent}%`;
        document.getElementById("serverRamDetail").textContent = `${info.ram.used_gb} GB / ${info.ram.total_gb} GB`;
    } else {
        document.getElementById("serverRam").textContent = "N/A";
        document.getElementById("serverRamDetail").textContent = "Install psutil for RAM data";
    }

    document.getElementById("serverDisk").textContent = `${info.disk?.percent || 0}%`;
    document.getElementById("serverDiskDetail").textContent = `${info.disk?.used_gb || 0} GB / ${info.disk?.total_gb || 0} GB`;
    document.getElementById("serverTemp").textContent = info.temperature === null || info.temperature === undefined ? "N/A" : `${info.temperature} °C`;
    document.getElementById("serverPlatform").textContent = info.platform || "N/A";
    document.getElementById("serverOs").textContent = info.system || "N/A";
    document.getElementById("serverOsDetail").textContent = `${info.release || "N/A"} / ${info.version || "N/A"}`;
    document.getElementById("serverHost").textContent = info.hostname || "N/A";
    document.getElementById("serverIp").textContent = info.local_ip || "N/A";
    document.getElementById("serverPython").textContent = info.python_version || "N/A";
    document.getElementById("serverPid").textContent = `PID ${info.process_id || "N/A"}`;
    document.getElementById("serverArch").textContent = info.architecture || "N/A";
    document.getElementById("serverProcessor").textContent = info.cpu?.processor || "N/A";
}

async function setDeviceStatus(deviceId, status) {
    await fetchJson(`/api/devices/${deviceId}/status`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
    });
    showToast(
        status === "online" ? "Thiết bị đã bật" : "Thiết bị đã tắt",
        `${deviceId} đang ${status === "online" ? "ON" : "OFF"}`,
        status === "online" ? "success" : "danger",
    );
    await refreshDashboard();
}

function updateTelegramStatus(data) {
    const telegramCard = document.getElementById("telegramStatusCard");
    const geminiCard = document.getElementById("geminiStatusCard");
    telegramCard.className = `telegram-status-card ${data.telegram_active ? "active" : "inactive"}`;
    geminiCard.className = `telegram-status-card ${data.gemini_configured ? "active" : "inactive"}`;
    document.getElementById("telegramStatusText").textContent = data.telegram_status || "Unknown";
    document.getElementById("geminiStatusText").textContent = data.gemini_configured ? `Gemini configured (${data.gemini_model || "auto"})` : "Gemini not configured";
    document.getElementById("telegramSettingsStatus").textContent = data.telegram_configured ? "Telegram configured" : "Telegram not configured";
    document.getElementById("geminiSettingsStatus").textContent = data.gemini_configured ? "Gemini ready" : "Model tự nhận nếu để trống";
}

async function loadSettings() {
    const data = await fetchJson("/api/settings");
    document.getElementById("telegramEnabled").checked = Boolean(data.telegram_enabled);
    document.getElementById("telegramChatId").value = data.telegram_chat_id || "";
    document.getElementById("geminiModel").value = data.gemini_model || "gemini-1.5-flash";
    updateTelegramStatus(data);
}

async function saveTelegramSettings() {
    await fetchJson("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            telegram_enabled: document.getElementById("telegramEnabled").checked,
            telegram_bot_token: document.getElementById("telegramBotToken").value,
            telegram_chat_id: document.getElementById("telegramChatId").value,
        }),
    });
    document.getElementById("telegramBotToken").value = "";
    showToast("Settings", "Đã lưu cấu hình Telegram", "success");
    await loadSettings();
}

async function saveGeminiSettings() {
    await fetchJson("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            gemini_api_key: document.getElementById("geminiApiKey").value,
            gemini_model: document.getElementById("geminiModel").value,
        }),
    });
    document.getElementById("geminiApiKey").value = "";
    showToast("Settings", "Đã lưu cấu hình Gemini", "success");
    await loadSettings();
}

async function testTelegram() {
    const result = await fetchJson("/api/settings/test-telegram", { method: "POST" });
    showToast("Telegram", result.message, "success");
}

function appendChatMessage(text, type) {
    const messages = document.getElementById("chatMessages");
    const message = document.createElement("div");
    message.className = `chat-message ${type}`;
    message.textContent = text;
    messages.appendChild(message);
    messages.scrollTop = messages.scrollHeight;
}

async function askAi() {
    const input = document.getElementById("aiQuestionInput");
    const question = input.value.trim();
    if (!question) {
        return;
    }
    appendChatMessage(question, "user");
    input.value = "";
    const result = await fetchJson("/api/ai-analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question }),
    });
    const providerLabels = {
        gemini: "Gemini",
        maintenance: "AI bảo trì",
        fallback: "Phân tích nội bộ",
    };
    appendChatMessage(`${providerLabels[result.provider] || "AI"}: ${result.answer}`, "ai");
}

function openAttackProgress(scenario) {
    pendingAttackScenario = scenario;
    const modal = document.getElementById("attackProgressModal");
    const steps = ATTACK_SCENARIOS[scenario] || ATTACK_SCENARIOS.all;
    document.getElementById("attackProgressTitle").textContent = `Security Demo: ${scenario}`;
    document.getElementById("attackProgressStatus").textContent = "Ready to execute";
    document.getElementById("attackProgressSteps").innerHTML = steps.map((step, index) => `
        <div class="attack-step pending" data-step="${index}">
            <strong>Step ${index + 1}</strong>
            <span>${step}</span>
        </div>
    `).join("");
    modal.classList.add("active");
}

async function animateAttackSteps() {
    const stepElements = [...document.querySelectorAll(".attack-step")];
    for (const [index, step] of stepElements.entries()) {
        step.className = "attack-step running";
        document.getElementById("attackProgressStatus").textContent = `Executing step ${index + 1}/${stepElements.length}`;
        await new Promise(resolve => setTimeout(resolve, 550));
        step.className = "attack-step done";
    }
}

async function runSecurityScenario(scenario) {
    await animateAttackSteps();
    const result = await fetchJson(`/api/security-demo/${scenario}`, { method: "POST" });
    const impactBox = document.getElementById("securityImpactBox");
    impactBox.innerHTML = `<strong>Attack Impact</strong>${(result.impacts || []).map(item => `<span>${item}</span>`).join("")}`;
    document.getElementById("attackProgressStatus").textContent = "Completed: alert created and mitigation applied";
    showToast("Security Demo", `Đã tác động ${result.alerts?.length || 0} thiết bị/dữ liệu`, "danger");
    await refreshDashboard();
}

async function runDemoLabTick() {
    const result = await fetchJson("/api/demo-lab/random-toggle", { method: "POST" });
    const changedCount = result.changed_devices?.length || 0;
    showToast("Auto Demo Lab", `Đã thay đổi trạng thái ${changedCount} thiết bị`, "success");
    await refreshDashboard();
}

function startAutoDemoLab() {
    if (autoDemoTimer) {
        return;
    }
    document.getElementById("autoDemoButton").disabled = true;
    document.getElementById("stopDemoButton").disabled = false;
    runDemoLabTick().catch(error => showToast("Auto Demo Lab", error.message, "danger"));
    autoDemoTimer = setInterval(() => {
        runDemoLabTick().catch(error => showToast("Auto Demo Lab", error.message, "danger"));
    }, 5000);
}

function stopAutoDemoLab() {
    if (!autoDemoTimer) {
        return;
    }
    clearInterval(autoDemoTimer);
    autoDemoTimer = null;
    document.getElementById("autoDemoButton").disabled = false;
    document.getElementById("stopDemoButton").disabled = true;
    showToast("Auto Demo Lab", "Đã dừng demo tự động", "info");
}

async function clearLogs() {
    await fetchJson("/api/alerts", { method: "DELETE" });
    await refreshDashboard();
}

async function copyIncidentReport() {
    const report = document.getElementById("incidentReport").textContent;
    await navigator.clipboard.writeText(report);
    showToast("Report", "Đã copy báo cáo", "success");
}

function downloadIncidentReport() {
    const report = document.getElementById("incidentReport").textContent;
    const blob = new Blob([report], { type: "text/plain;charset=utf-8" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `iot-security-lab-report-${new Date().toISOString().slice(0, 10)}.txt`;
    link.click();
    URL.revokeObjectURL(link.href);
}

async function refreshServerInfo() {
    try {
        updateServerInfo(await fetchJson("/api/server-info"));
    } catch (error) {
        console.error("Cannot load server info:", error);
    }
}

async function refreshDashboard() {
    try {
        const [summary, devices, sensorData, alerts, insights, dataset] = await Promise.all([
            fetchJson("/api/summary"),
            fetchJson("/api/devices"),
            fetchJson("/api/sensor-data"),
            fetchJson("/api/alerts"),
            fetchJson("/api/lab-insights"),
            fetchJson("/api/dataset-analysis"),
        ]);

        updateSummary(summary);
        renderDevices(devices);
        detectDeviceStatusChanges(devices);
        renderSensorData(sensorData);
        renderAlerts(alerts);
        renderLabInsights(insights, devices);
        renderDatasetAnalysis(dataset);
        updateChart(sensorData);
    } catch (error) {
        console.error("Backend is not available or returned an error:", error);
    }
}

function initTabs() {
    document.querySelectorAll(".tab-button").forEach(button => {
        button.addEventListener("click", () => {
            document.querySelectorAll(".tab-button").forEach(item => item.classList.remove("active"));
            document.querySelectorAll(".tab-panel").forEach(item => item.classList.remove("active"));
            button.classList.add("active");
            document.getElementById(button.dataset.tab).classList.add("active");
            if (sensorChart) {
                setTimeout(() => sensorChart.resize(), 50);
            }
        });
    });
}

document.addEventListener("click", event => {
    const securityDemoButton = event.target.closest(".security-demo-button");
    if (securityDemoButton) {
        openAttackProgress(securityDemoButton.dataset.scenario);
        return;
    }

    const runAttackNowButton = event.target.closest("#runAttackNowButton");
    if (runAttackNowButton && pendingAttackScenario) {
        runAttackNowButton.disabled = true;
        runSecurityScenario(pendingAttackScenario).catch(error => {
            console.error("Cannot run security demo:", error);
            showToast("Security Demo", error.message || "Không thể chạy kịch bản", "danger");
        }).finally(() => {
            runAttackNowButton.disabled = false;
        });
        return;
    }

    const closeAttackProgressButton = event.target.closest("#closeAttackProgressButton");
    if (closeAttackProgressButton) {
        document.getElementById("attackProgressModal").classList.remove("active");
        return;
    }

    const autoDemoButton = event.target.closest("#autoDemoButton");
    if (autoDemoButton) {
        startAutoDemoLab();
        return;
    }

    const stopDemoButton = event.target.closest("#stopDemoButton");
    if (stopDemoButton) {
        stopAutoDemoLab();
        return;
    }

    const saveTelegramSettingsButton = event.target.closest("#saveTelegramSettingsButton");
    if (saveTelegramSettingsButton) {
        saveTelegramSettings().catch(error => {
            console.error("Cannot save Telegram settings:", error);
            showToast("Settings", "Không thể lưu Telegram", "danger");
        });
        return;
    }

    const saveGeminiSettingsButton = event.target.closest("#saveGeminiSettingsButton");
    if (saveGeminiSettingsButton) {
        saveGeminiSettings().catch(error => {
            console.error("Cannot save Gemini settings:", error);
            showToast("Settings", "Không thể lưu Gemini", "danger");
        });
        return;
    }

    const chatBubbleButton = event.target.closest("#chatBubbleButton");
    if (chatBubbleButton) {
        document.getElementById("chatBubblePanel").classList.toggle("active");
        return;
    }

    const closeChatButton = event.target.closest("#closeChatButton");
    if (closeChatButton) {
        document.getElementById("chatBubblePanel").classList.remove("active");
        return;
    }

    const testTelegramButton = event.target.closest("#testTelegramButton");
    if (testTelegramButton) {
        testTelegram().catch(error => {
            console.error("Cannot test Telegram:", error);
            showToast("Telegram", error.message || "Gửi test thất bại", "danger");
        });
        return;
    }

    const quickPrompt = event.target.closest(".quick-prompt");
    if (quickPrompt) {
        document.getElementById("aiQuestionInput").value = quickPrompt.dataset.question;
        askAi().catch(error => {
            console.error("Cannot ask AI:", error);
            appendChatMessage("Không thể phân tích lúc này.", "ai");
        });
        return;
    }

    const askAiButton = event.target.closest("#askAiButton");
    if (askAiButton) {
        askAi().catch(error => {
            console.error("Cannot ask AI:", error);
            appendChatMessage("Không thể phân tích lúc này.", "ai");
        });
        return;
    }

    const clearButton = event.target.closest("#clearLogButton");
    if (clearButton) {
        clearLogs().catch(error => {
            console.error("Cannot clear logs:", error);
        });
        return;
    }

    const copyReportButton = event.target.closest("#copyReportButton");
    if (copyReportButton) {
        copyIncidentReport().catch(error => {
            console.error("Cannot copy report:", error);
            showToast("Report", "Không thể copy báo cáo", "danger");
        });
        return;
    }

    const downloadReportButton = event.target.closest("#downloadReportButton");
    if (downloadReportButton) {
        downloadIncidentReport();
        return;
    }

    const button = event.target.closest(".action-button");
    if (!button) {
        return;
    }
    setDeviceStatus(button.dataset.deviceId, button.dataset.status).catch(error => {
        console.error("Cannot update device status:", error);
    });
});

document.addEventListener("keydown", event => {
    if (event.key === "Enter" && event.target.id === "aiQuestionInput") {
        askAi().catch(error => {
            console.error("Cannot ask AI:", error);
            appendChatMessage("Không thể phân tích lúc này.", "ai");
        });
    }
});

document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    initChart();
    initInsightCharts();
    updateClock();
    refreshDashboard();
    refreshServerInfo();
    loadSettings().catch(error => console.error("Cannot load settings:", error));
    setInterval(updateClock, 1000);
    setInterval(refreshDashboard, REFRESH_INTERVAL);
    setInterval(refreshServerInfo, SERVER_INFO_INTERVAL);
});
