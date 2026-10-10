// -----------------------------
// TEST DATA
// -----------------------------

const networkData = {
    total_packets: 1250,
    normal_packets: 1120,
    suspicious_packets: 130,
    health_score: 87
};


// -----------------------------
// UPDATE DASHBOARD
// -----------------------------

document.getElementById("totalPackets").textContent =
    networkData.total_packets;

document.getElementById("normalPackets").textContent =
    networkData.normal_packets;

document.getElementById("suspiciousPackets").textContent =
    networkData.suspicious_packets;

document.getElementById("healthScore").textContent =
    networkData.health_score + "%";



// ==========================================
// NETWORK TRAFFIC CHART - BACKEND DATA
// ==========================================

const trafficCanvas = document.getElementById("trafficChart");

const trafficChart = new Chart(trafficCanvas, {
    type: "bar",

    data: {
        labels: ["Normal", "Mixed", "Heavy"],

        datasets: [
            {
                label: "Data Packets",
                data: [0, 0, 0]
            },
            {
                label: "Control Packets",
                data: [0, 0, 0]
            },
            {
                label: "Errored Packets",
                data: [0, 0, 0]
            }
        ]
    },

    options: {
        responsive: true,

        plugins: {
            legend: {
                display: true
            },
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


// ==========================================
// LOAD TRAFFIC CHART FROM BACKEND
// ==========================================

async function loadTrafficChart() {
    try {
        const response = await fetch(
            "http://127.0.0.1:5000/api/traffic"
        );

        if (!response.ok) {
            throw new Error("Failed to load traffic chart data");
        }

        const records = await response.json();

        const scenarios = ["normal", "mixed", "heavy"];

        const trafficRecords = scenarios.map(scenario =>
            records.find(record =>
                record.scenario === scenario
            )
        );

        if (trafficRecords.some(record => !record)) {
            throw new Error("One or more traffic scenarios are missing");
        }

        trafficChart.data.datasets[0].data =
            trafficRecords.map(record => record.data_packets || 0);

        trafficChart.data.datasets[1].data =
            trafficRecords.map(record => record.control_packets || 0);

        trafficChart.data.datasets[2].data =
            trafficRecords.map(record => record.data_packets_errored || 0);

        trafficChart.update();

        console.log("Traffic chart updated from backend");

    } catch (error) {
        console.error("Traffic chart error:", error.message);
    }
}

loadTrafficChart();






// -----------------------------
// SECURITY CHART
// -----------------------------

const securityCanvas =
    document.getElementById("securityChart");

new Chart(securityCanvas, {

    type: "doughnut",

    data: {

        labels: [
            "Normal",
            "Suspicious"
        ],

        datasets: [
            {
                data: [
                    networkData.normal_packets,
                    networkData.suspicious_packets
                ]
            }
        ]
    },

    options: {
        responsive: true
    }
});
// ==========================================
// PROTOCOL DISTRIBUTION CHART
// ==========================================

const protocolCanvas =
    document.getElementById("protocolChart");

new Chart(protocolCanvas, {

    type: "doughnut",

    data: {

        labels: [
            "TCP",
            "UDP",
            "ICMP",
            "DNS",
            "Other"
        ],

        datasets: [

            {
                data: [
                    600,
                    300,
                    150,
                    100,
                    100
                ]
            }

        ]

    },

    options: {

        responsive: true,

        plugins: {

            legend: {
                display: true
            }

        }

    }

});


// -----------------------------
// TEST SECURITY ALERTS
// -----------------------------

const alerts = [

    {
        time: "10:12",
        source: "192.168.1.10",
        destination: "192.168.1.20",
        protocol: "TCP",
        alert: "Port Scan"
    },

    {
        time: "10:18",
        source: "192.168.1.15",
        destination: "192.168.1.30",
        protocol: "UDP",
        alert: "Suspicious Traffic"
    }

];


const alertTable =
    document.getElementById("alertTable");


alerts.forEach(alert => {

    const row = document.createElement("tr");

    row.innerHTML = `
        <td>${alert.time}</td>
        <td>${alert.source}</td>
        <td>${alert.destination}</td>
        <td>${alert.protocol}</td>
        <td>${alert.alert}</td>
    `;

    alertTable.appendChild(row);

});

// ==========================================
// BACKEND API CONNECTION
// ==========================================

// This is a temporary URL.
// Person 3 will give us the real URL later.
const API_BASE_URL = "http://127.0.0.1:5000";


// ==========================================
// LOAD NETWORK STATISTICS
// ==========================================

async function loadStats() {

    try {

        const response = await fetch(
            `${API_BASE_URL}/api/traffic`
        );

        if (!response.ok) {
            throw new Error("Failed to load traffic statistics");
        }

        const result = await response.json();

        console.log("Traffic data received:", result);

        // Backend returns an array
        const data = Array.isArray(result)
            ? result.find(item => item.scenario === "normal") || result[0]
            : result;

        if (!data) {
            return;
        }

        const totalPackets =
            (data.data_packets || 0) +
            (data.control_packets || 0);

        const normalPackets =
            Math.max(
                0,
                (data.data_packets || 0) -
                (data.data_packets_errored || 0)
            );

        const suspiciousPackets =
            data.data_packets_errored || 0;

        document.getElementById("totalPackets").textContent =
            totalPackets.toLocaleString();

        document.getElementById("normalPackets").textContent =
            normalPackets.toLocaleString();

        document.getElementById("suspiciousPackets").textContent =
            suspiciousPackets.toLocaleString();

    } catch (error) {

        console.log(
            "Backend not connected:",
            error.message
        );

    }
}

// ==========================================
// LOAD SECURITY ALERTS
// ==========================================

async function loadAlerts() {

    try {

        const response = await fetch(
            `${API_BASE_URL}/api/alerts`
        );

        if (!response.ok) {
            throw new Error("Failed to load security alerts");
        }

        const alerts = await response.json();

        console.log("Alerts received:", alerts);

        const alertTable =
            document.getElementById("alertTable");

        // Clear existing rows
        alertTable.innerHTML = "";

        alerts.forEach(alert => {

            const row = document.createElement("tr");

            row.innerHTML = `
                <td>${alert.timestamp || "-"}</td>
                <td>${alert.source_ip || "-"}</td>
                <td>${alert.destination_ip || "-"}</td>
                <td>Security</td>
                <td>${alert.alert_type || "Alert"} (${alert.severity || "UNKNOWN"})</td>
            `;

            alertTable.appendChild(row);

        });

    } catch (error) {

        console.log(
            "Alerts unavailable:",
            error.message
        );

    }
}

// ==========================================
// START API FUNCTIONS
// ==========================================

loadStats();
loadAlerts();
async function loadHealthScore() {

    try {

        const response = await fetch(
            `${API_BASE_URL}/api/health-score`
        );

        if (!response.ok) {
            throw new Error("Failed to load health score");
        }

        const data = await response.json();

        console.log("Health score received:", data);

        document.getElementById("healthScore").textContent =
            `${data.score}%`;

    } catch (error) {

        console.log(
            "Health score unavailable:",
            error.message
        );

    }
}

loadHealthScore();
// ==========================================
// DASHBOARD STATUS
// ==========================================

function updateLastUpdated() {

    const now = new Date();

    const time =
        now.toLocaleTimeString();

    document.getElementById(
        "lastUpdated"
    ).textContent = time;
}


// ==========================================
// BACKEND CONNECTION STATUS
// ==========================================

async function checkBackendStatus() {

    const indicator =
        document.getElementById(
            "connectionIndicator"
        );

    const status =
        document.getElementById(
            "connectionStatus"
        );

    try {

        const response =
            await fetch(
                `${API_BASE_URL}/api/traffic`
            );

        if (!response.ok) {

            throw new Error(
                "Backend returned an error"
            );

        }

        indicator.textContent = "●";

        status.textContent =
            "Backend Connected";

    }

    catch (error) {

        indicator.textContent = "●";

        status.textContent =
            "Backend Offline";

    }

}


// ==========================================
// REFRESH BUTTON
// ==========================================

document
    .getElementById("refreshButton")
    .addEventListener("click", async () => {

        await loadStats();

        await loadAlerts();

        await checkBackendStatus();

        updateLastUpdated();

    });


// ==========================================
// INITIAL STATUS CHECK
// ==========================================

checkBackendStatus();

updateLastUpdated();
