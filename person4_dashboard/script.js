
"use strict";

// =====================================================
// NETWORK SECURITY DASHBOARD - LIVE BACKEND INTEGRATION
// =====================================================

const API_BASE_URL = "http://127.0.0.1:5000";

const $ = (id) => document.getElementById(id);

function formatNumber(value) {
    const number = Number(value);
    return Number.isFinite(number) ? number.toLocaleString() : "--";
}

async function fetchJSON(endpoint) {
    const response = await fetch(`${API_BASE_URL}${endpoint}`);

    if (!response.ok) {
        throw new Error(`${endpoint} returned HTTP ${response.status}`);
    }

    return response.json();
}

function showTableMessage(message) {
    const table = $("alertTable");
    if (!table) return;

    table.replaceChildren();

    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = 5;
    cell.textContent = message;

    row.appendChild(cell);
    table.appendChild(row);
}

// =====================================================
// CHARTS
// All chart data starts empty and is populated by APIs.
// =====================================================

let trafficChart = null;
let securityChart = null;
let protocolChart = null;

function initialiseCharts() {
    if (typeof Chart === "undefined") {
        console.error("Chart.js could not be loaded.");
        return;
    }

    const trafficCanvas = $("trafficChart");

    if (trafficCanvas) {
        trafficChart = new Chart(trafficCanvas, {
            type: "bar",
            data: {
                labels: [],
                datasets: [
                    { label: "Data Packets", data: [] },
                    { label: "Control Packets", data: [] },
                    { label: "Errored Packets", data: [] }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: { display: true },
                    title: {
                        display: true,
                        text: "Traffic Comparison by Scenario"
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        title: {
                            display: true,
                            text: "Number of Packets"
                        }
                    },
                    x: {
                        title: {
                            display: true,
                            text: "Traffic Scenario"
                        }
                    }
                }
            }
        });
    }

    const securityCanvas = $("securityChart");

    if (securityCanvas) {
        securityChart = new Chart(securityCanvas, {
            type: "doughnut",
            data: {
                labels: ["Critical", "High", "Medium", "Low"],
                datasets: [{
                    label: "Security Alerts",
                    data: [0, 0, 0, 0]
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: "Security Alert Severity"
                    },
                    legend: { display: true }
                }
            }
        });
    }

    const protocolCanvas = $("protocolChart");

    if (protocolCanvas) {
        protocolChart = new Chart(protocolCanvas, {
            type: "doughnut",
            data: {
                labels: ["Protocol data unavailable"],
                datasets: [{
                    label: "Protocol Distribution",
                    data: [1]
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: "Protocol Distribution (API data unavailable)"
                    },
                    legend: { display: true }
                }
            }
        });
    }
}

// =====================================================
// LOAD DASHBOARD STATISTICS
// GET /api/stats
// =====================================================

async function loadStats() {
    try {
        const stats = await fetchJSON("/api/stats");

        console.log("Dashboard statistics received:", stats);

        const traffic = stats.latest_traffic || {};

        const dataPackets = Number(traffic.data_packets) || 0;
        const controlPackets = Number(traffic.control_packets) || 0;
        const erroredPackets = Number(traffic.data_packets_errored) || 0;

        const totalPackets = dataPackets + controlPackets;

        // This is a derived count, not an IDS classification.
        const nonErroredDataPackets = Math.max(
            0,
            dataPackets - erroredPackets
        );

        if ($("totalPackets")) {
            $("totalPackets").textContent = formatNumber(totalPackets);
        }

        if ($("normalPackets")) {
            $("normalPackets").textContent =
                formatNumber(nonErroredDataPackets);
        }

        // This card should be labelled "Security Alerts" in index.html.
        if ($("suspiciousPackets")) {
            $("suspiciousPackets").textContent =
                formatNumber(stats.total_alerts);
        }

        console.log("Dashboard statistics updated from /api/stats.");
    } catch (error) {
        console.error("Unable to load dashboard statistics:", error.message);
    }
}

// =====================================================
// LOAD TRAFFIC CHART
// GET /api/traffic
// =====================================================

async function loadTrafficChart() {
    try {
        const records = await fetchJSON("/api/traffic");

        if (!Array.isArray(records)) {
            throw new Error("Traffic API did not return an array.");
        }

        console.log("Traffic records received:", records);

        if (!trafficChart) return;

        const scenarios = ["normal", "mixed", "heavy"];

        // Include only scenarios actually returned by the backend.
        const availableRecords = scenarios
            .map(scenario => records.find(record =>
                String(record.scenario || "").toLowerCase() === scenario
            ))
            .filter(Boolean);

        trafficChart.data.labels = availableRecords.map(record =>
            String(record.scenario).toUpperCase()
        );

        trafficChart.data.datasets[0].data = availableRecords.map(record =>
            Number(record.data_packets) || 0
        );

        trafficChart.data.datasets[1].data = availableRecords.map(record =>
            Number(record.control_packets) || 0
        );

        trafficChart.data.datasets[2].data = availableRecords.map(record =>
            Number(record.data_packets_errored) || 0
        );

        trafficChart.update();

        console.log("Traffic chart updated from /api/traffic.");
    } catch (error) {
        console.error("Unable to load traffic chart:", error.message);
    }
}

// =====================================================
// LOAD SECURITY ALERTS
// GET /api/alerts
// =====================================================

async function loadAlerts() {
    try {
        const alerts = await fetchJSON("/api/alerts");

        console.log("Security alerts received:", alerts);

        const table = $("alertTable");

        if (!table) {
            console.error("Alert table body #alertTable was not found.");
            return;
        }

        table.replaceChildren();

        if (!Array.isArray(alerts) || alerts.length === 0) {
            showTableMessage("No security alerts returned by the backend.");
            updateSecurityChart([]);
            return;
        }

        for (const alert of alerts) {
            const row = document.createElement("tr");

            const alertType = String(alert.alert_type || "Security alert");
            const description = String(
                alert.description || "No description provided"
            );

            const isDemo =
                /ICMP_NETWORK_SWEEP/i.test(alertType) ||
                /SYNTHETIC DEMO DATA/i.test(description);

            const cleanDescription = description
    .replace(/synthetic demo data/gi, "")
    .trim();

const alertDescription = isDemo
    ? `${alertType}: ${cleanDescription} [DEMO — SYNTHETIC DATA — NOT A REAL DETECTED ATTACK]`
    : `${alertType}: ${cleanDescription}`;

const values = [
    alert.timestamp || "-",
    alert.source_ip || "-",
    alert.destination_ip || "-",
    alert.severity || "UNKNOWN",
    alertDescription
];

            if (isDemo) {
                values[4] += " — DEMO — SYNTHETIC DATA";
                row.classList.add("demo-alert");
                row.title =
                    "Synthetic demonstration data; not evidence of a real attack.";
            }

            for (const value of values) {
                const cell = document.createElement("td");
                cell.textContent = String(value);
                row.appendChild(cell);
            }

            table.appendChild(row);
        }

        updateSecurityChart(alerts);

        console.log("Alert table updated from /api/alerts.");
    } catch (error) {
        console.error("Unable to load security alerts:", error.message);
        showTableMessage("Unable to load alerts. Check the backend connection.");
    }
}

// =====================================================
// UPDATE SECURITY CHART FROM REAL ALERTS
// =====================================================

function updateSecurityChart(alerts) {
    if (!securityChart) return;

    const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

    securityChart.data.datasets[0].data = severities.map(severity =>
        alerts.filter(alert =>
            String(alert.severity || "").toUpperCase() === severity
        ).length
    );

    securityChart.update();
}

// =====================================================
// LOAD NETWORK HEALTH SCORE
// GET /api/health-score
// =====================================================

async function loadHealthScore() {
    try {
        const result = await fetchJSON("/api/health-score");

        console.log("Health scores received:", result);

        // The backend returns health-score records as an array.
        const scores = Array.isArray(result) ? result : [result];

        const latest = scores.length > 0 ? scores[0] : null;

        if ($("healthScore")) {
            if (latest && latest.score !== null &&
                latest.score !== undefined &&
                Number.isFinite(Number(latest.score))) {
                $("healthScore").textContent = `${latest.score}%`;
            } else {
                $("healthScore").textContent = "--";
            }
        }
    } catch (error) {
        console.error("Unable to load network health score:", error.message);

        if ($("healthScore")) {
            $("healthScore").textContent = "--";
        }
    }
}

// =====================================================
// BACKEND CONNECTION STATUS
// =====================================================

async function checkBackendStatus() {
    const indicator = $("connectionIndicator");
    const status = $("connectionStatus");

    try {
        await fetchJSON("/");

        if (indicator) {
            indicator.textContent = "●";
            indicator.style.color = "#22c55e";
        }

        if (status) {
            status.textContent = "Backend Connected";
        }
    } catch (error) {
        if (indicator) {
            indicator.textContent = "●";
            indicator.style.color = "#ef4444";
        }

        if (status) {
            status.textContent = "Backend Offline";
        }

        console.error("Backend connection check failed:", error.message);
    }
}

// =====================================================
// LAST UPDATED
// =====================================================

function updateLastUpdated() {
    const element = $("lastUpdated");

    if (element) {
        element.textContent = new Date().toLocaleTimeString();
    }
}

// =====================================================
// REFRESH DASHBOARD
// =====================================================

async function refreshDashboard() {
    await Promise.all([
        loadStats(),
        loadAlerts(),
        loadTrafficChart(),
        loadHealthScore(),
        checkBackendStatus()
    ]);

    updateLastUpdated();
}

function startDashboard() {
    initialiseCharts();

    const refreshButton = $("refreshButton");

    if (refreshButton) {
        refreshButton.addEventListener("click", refreshDashboard);
    }

    refreshDashboard();
}

if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startDashboard);
} else {
    startDashboard();
}
