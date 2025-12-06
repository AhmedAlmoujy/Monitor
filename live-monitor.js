// Event data management
let events = [];
let totalEvents = 0;
let normalCount = 0;
let anomalyCount = 0;
let threatCount = 0;
let reconCount = 0;

// Anomaly score history for chart
let anomalyScoreHistory = [];
const maxChartPoints = 30;

const ipRanges = ['192.168.1', '10.0.0', '172.16.0', '8.8.8', '203.0.113'];
const userIds = ['u105', 'u27', 'u89', 'u142', 'u201', 'u56'];

// Initialize
document.addEventListener('DOMContentLoaded', function () {
    updateClock();
    setInterval(updateClock, 1000);

    // Initialize chart
    initializeChart();

    // Generate first event
    generateEvent();

    // Continue generating events
    setInterval(() => {
        generateEvent();
    }, getRandomInterval());

    // Update stats
    setInterval(updateStats, 1000);
});

function updateClock() {
    const now = new Date();
    const timeString = now.toLocaleString('en-US', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    });
    document.getElementById('current-time').textContent = timeString;
}

function getRandomInterval() {
    return Math.floor(Math.random() * 2500) + 1500; // 1.5-4 seconds
}

function generateRandomIP(range) {
    return `${range}.${Math.floor(Math.random() * 254) + 1}`;
}

function getCurrentTimestamp() {
    const now = new Date();
    const year = now.getFullYear();
    const month = String(now.getMonth() + 1).padStart(2, '0');
    const day = String(now.getDate()).padStart(2, '0');
    const hours = String(now.getHours()).padStart(2, '0');
    const minutes = String(now.getMinutes()).padStart(2, '0');
    const seconds = String(now.getSeconds()).padStart(2, '0');
    return `${year}-${month}-${day} ${hours}:${minutes}:${seconds}`;
}

function generateEvent() {
    totalEvents++;
    const eventType = Math.random();
    let event;

    if (eventType < 0.4) {
        event = generateNetworkSecurityEvent();
    } else if (eventType < 0.7) {
        event = generateUserBehaviorEvent();
    } else {
        event = generateThreatEvent();
    }

    displayJSONEvent(event);
    updateAnomalyChart(event);

    // Auto-scroll
    const terminal = document.getElementById('terminal-output');
    terminal.scrollTop = terminal.scrollHeight;

    // Remove old events
    if (terminal.children.length > 25) {
        terminal.removeChild(terminal.firstChild);
    }
}

function generateNetworkSecurityEvent() {
    const srcRange = ipRanges[Math.floor(Math.random() * ipRanges.length)];
    const dstRange = ipRanges[Math.floor(Math.random() * ipRanges.length)];
    const anomalyScore = Math.random();
    const isAnomaly = anomalyScore > 0.7;

    if (isAnomaly) {
        anomalyCount++;
        reconCount++;
        if (anomalyScore > 0.85) threatCount++;
    } else {
        normalCount++;
    }

    const event = {
        timestamp: getCurrentTimestamp(),
        srcip: generateRandomIP(srcRange),
        dstip: generateRandomIP(dstRange),
        event_id: `evt_${Math.random().toString(36).substr(2, 6)}`,
        sequence_id: `seq_${Math.floor(Math.random() * 100000)}`,
        node_embedding_index: Math.floor(Math.random() * 300),
        sequence_embedding_score: parseFloat((Math.random() * 0.5 + 0.5).toFixed(2)),
        anomaly_score: parseFloat(anomalyScore.toFixed(2)),
        threshold: 0.7,
        is_anomaly: isAnomaly,
        predicted_class: isAnomaly ? 'Reconnaissance' : 'Normal',
        class_probabilities: {
            Normal: parseFloat((isAnomaly ? Math.random() * 0.2 : Math.random() * 0.3 + 0.7).toFixed(2)),
            Reconnaissance: parseFloat((isAnomaly ? Math.random() * 0.3 + 0.7 : Math.random() * 0.2).toFixed(2))
        }
    };

    if (anomalyScore > 0.85) {
        addHighRiskEvent(event.srcip, event.dstip, event.anomaly_score);
    }

    return event;
}

function generateUserBehaviorEvent() {
    const userId = userIds[Math.floor(Math.random() * userIds.length)];
    const eventVariant = Math.random();

    normalCount++;

    if (eventVariant < 0.5) {
        const hour = Math.floor(Math.random() * 24);
        const minute = Math.floor(Math.random() * 60);
        const actualTime = `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`;

        return {
            user_id: userId,
            timestamp: getCurrentTimestamp(),
            feature: 'login_time',
            expected_pattern: '08:00 - 09:00',
            actual_value: actualTime,
            deviation_score: parseFloat((Math.random() * 0.3 + 0.7).toFixed(2)),
            is_outlier: true,
            reason: 'Unusual login time'
        };
    } else {
        return {
            user_id: userId,
            timestamp: getCurrentTimestamp(),
            avg_latency_ms: Math.floor(Math.random() * 300) + 100,
            avg_hold_time_ms: Math.floor(Math.random() * 200) + 50,
            mouse_velocity: parseFloat((Math.random() * 1.5).toFixed(2)),
            stress_score: parseFloat((Math.random() * 0.5 + 0.5).toFixed(2)),
            stress_level: Math.random() > 0.5 ? 'high' : 'medium',
            is_stressed: Math.random() > 0.4
        };
    }
}

function generateThreatEvent() {
    const userId = userIds[Math.floor(Math.random() * userIds.length)];
    const riskScore = Math.floor(Math.random() * 40) + 60;

    anomalyCount++;
    if (riskScore > 80) threatCount++;

    return {
        user_id: userId,
        risk_score: riskScore,
        risk_level: riskScore > 80 ? 'high' : 'medium',
        factors: {
            anomaly_frequency: parseFloat((Math.random() * 0.3 + 0.7).toFixed(2)),
            profiling_deviation: parseFloat((Math.random() * 0.3 + 0.6).toFixed(2)),
            stress_signals: parseFloat((Math.random() * 0.4 + 0.6).toFixed(2)),
            sensitive_file_access: Math.random() > 0.5,
            failed_logins: Math.floor(Math.random() * 6)
        },
        top_reasons: [
            'High anomaly activity',
            'Multiple logins from unusual locations',
            'High stress score',
            'Access to confidential folders'
        ],
        timestamp: getCurrentTimestamp()
    };
}

function displayJSONEvent(event) {
    const terminal = document.getElementById('terminal-output');
    const eventDiv = document.createElement('div');
    eventDiv.className = 'json-event';
    eventDiv.innerHTML = formatJSON(event, 0);
    terminal.appendChild(eventDiv);
}

function formatJSON(obj, indent = 0) {
    const indentClass = `json-indent-${Math.min(indent, 3)}`;
    let html = '';

    if (typeof obj === 'object' && obj !== null) {
        if (Array.isArray(obj)) {
            html += `<div class="json-line ${indentClass}"><span class="json-bracket">[</span></div>`;
            obj.forEach((item, index) => {
                html += formatJSON(item, indent + 1);
                if (index < obj.length - 1) html += '<span class="json-comma">,</span>';
                html += '\n';
            });
            html += `<div class="json-line ${indentClass}"><span class="json-bracket">]</span></div>`;
        } else {
            html += `<div class="json-line ${indentClass}"><span class="json-bracket">{</span></div>`;
            const keys = Object.keys(obj);
            keys.forEach((key, index) => {
                const value = obj[key];
                const nextIndentClass = `json-indent-${Math.min(indent + 1, 3)}`;

                html += `<div class="json-line ${nextIndentClass}">`;
                html += `<span class="json-key">"${key}"</span>`;
                html += `<span class="json-colon">: </span>`;
                html += formatValue(value, indent + 1);
                if (index < keys.length - 1) html += '<span class="json-comma">,</span>';
                html += '</div>';
            });
            html += `<div class="json-line ${indentClass}"><span class="json-bracket">}</span></div>`;
        }
    }

    return html;
}

function formatValue(value, indent) {
    if (typeof value === 'string') {
        return `<span class="json-string">"${escapeHtml(value)}"</span>`;
    } else if (typeof value === 'number') {
        return `<span class="json-number">${value}</span>`;
    } else if (typeof value === 'boolean') {
        return `<span class="json-boolean">${value}</span>`;
    } else if (value === null) {
        return `<span class="json-null">null</span>`;
    } else if (typeof value === 'object') {
        return formatJSON(value, indent);
    }
    return escapeHtml(String(value));
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function addHighRiskEvent(srcip, dstip, score) {
    const riskList = document.getElementById('high-risk-list');
    const riskItem = document.createElement('div');

    riskItem.className = 'risk-item';
    riskItem.innerHTML = `
        <div class="risk-ip">${srcip} → ${dstip}</div>
        <div class="risk-score">Score: <span>${(score * 100).toFixed(0)}%</span></div>
    `;

    riskList.insertBefore(riskItem, riskList.firstChild);

    while (riskList.children.length > 5) {
        riskList.removeChild(riskList.lastChild);
    }
}

function updateStats() {
    document.getElementById('total-events').textContent = totalEvents;
    document.getElementById('normal-count').textContent = normalCount;
    document.getElementById('anomaly-count').textContent = anomalyCount;
    document.getElementById('threat-count').textContent = threatCount;
    document.getElementById('event-rate').textContent = Math.floor(Math.random() * 10) + 15;

    const total = normalCount + reconCount;
    if (total > 0) {
        document.getElementById('normal-percent').textContent = `${((normalCount / total) * 100).toFixed(1)}%`;
        document.getElementById('recon-percent').textContent = `${((reconCount / total) * 100).toFixed(1)}%`;
    }
}

function updateAnomalyChart(event) {
    const score = event.anomaly_score || event.risk_score / 100 || 0;
    anomalyScoreHistory.push(score);
    if (anomalyScoreHistory.length > maxChartPoints) {
        anomalyScoreHistory.shift();
    }
    drawChart();
}

// Chart functionality
let chartCanvas;
let chartCtx;

function initializeChart() {
    chartCanvas = document.getElementById('anomaly-chart');
    chartCtx = chartCanvas.getContext('2d');
    chartCanvas.width = chartCanvas.offsetWidth;
    chartCanvas.height = chartCanvas.offsetHeight;

    for (let i = 0; i < maxChartPoints; i++) {
        anomalyScoreHistory.push(0);
    }

    drawChart();
}

function drawChart() {
    const canvas = chartCanvas;
    const ctx = chartCtx;
    const width = canvas.width;
    const height = canvas.height;

    ctx.clearRect(0, 0, width, height);

    // Grid
    ctx.strokeStyle = 'rgba(79, 209, 197, 0.1)';
    ctx.lineWidth = 1;

    for (let i = 0; i <= 4; i++) {
        const y = (height / 4) * i;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();

        ctx.fillStyle = '#718096';
        ctx.font = '12px Inter';
        ctx.fillText((1 - (i * 0.25)).toFixed(2), 5, y - 5);
    }

    // Threshold line
    const thresholdY = height - (0.7 * height);
    ctx.strokeStyle = 'rgba(252, 129, 129, 0.5)';
    ctx.lineWidth = 2;
    ctx.setLineDash([5, 5]);
    ctx.beginPath();
    ctx.moveTo(0, thresholdY);
    ctx.lineTo(width, thresholdY);
    ctx.stroke();
    ctx.setLineDash([]);

    if (anomalyScoreHistory.length < 2) return;

    const stepX = width / (maxChartPoints - 1);
    const gradient = ctx.createLinearGradient(0, 0, width, 0);
    gradient.addColorStop(0, '#4fd1c5');
    gradient.addColorStop(0.5, '#9f7aea');
    gradient.addColorStop(1, '#fc8181');

    ctx.strokeStyle = gradient;
    ctx.lineWidth = 3;
    ctx.shadowColor = '#4fd1c5';
    ctx.shadowBlur = 10;

    ctx.beginPath();
    anomalyScoreHistory.forEach((value, index) => {
        const x = index * stepX;
        const y = height - (value * height);
        if (index === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.shadowBlur = 0;

    // Fill
    const areaGradient = ctx.createLinearGradient(0, 0, 0, height);
    areaGradient.addColorStop(0, 'rgba(79, 209, 197, 0.3)');
    areaGradient.addColorStop(1, 'rgba(79, 209, 197, 0.0)');

    ctx.fillStyle = areaGradient;
    ctx.lineTo(width, height);
    ctx.lineTo(0, height);
    ctx.closePath();
    ctx.fill();
}

window.addEventListener('resize', () => {
    if (chartCanvas) {
        chartCanvas.width = chartCanvas.offsetWidth;
        chartCanvas.height = chartCanvas.offsetHeight;
        drawChart();
    }
});
