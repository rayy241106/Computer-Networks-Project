import json

from analyzer import NetworkAnalyzer
from health_score import calculate_health_score, health_status


# Create IDS analyzer
analyzer = NetworkAnalyzer()


# -------------------------------------------------
# ATTACK 1: Port Scan
# -------------------------------------------------

for port in range(1, 31):

    packet = {
        "src": "192.168.1.50",
        "dst": "192.168.1.20",
        "protocol": "TCP",
        "dst_port": port
    }

    analyzer.process_packet(packet)


# -------------------------------------------------
# ATTACK 2: High Packet Rate
# -------------------------------------------------

for i in range(150):

    packet = {
        "src": "192.168.1.100",
        "dst": "192.168.1.20",
        "protocol": "TCP",
        "dst_port": 80
    }

    analyzer.process_packet(packet)


# -------------------------------------------------
# ATTACK 3: ICMP Flood
# -------------------------------------------------

for i in range(60):

    packet = {
        "src": "192.168.1.200",
        "dst": "192.168.1.20",
        "protocol": "ICMP"
    }

    analyzer.process_packet(packet)


# -------------------------------------------------
# ATTACK 4: SYN Flood
# -------------------------------------------------

for i in range(60):

    packet = {
        "src": "192.168.1.250",
        "dst": "192.168.1.20",
        "protocol": "TCP_SYN",
        "dst_port": 80
    }

    analyzer.process_packet(packet)


# -------------------------------------------------
# DETECT THREATS
# -------------------------------------------------

alerts = analyzer.detect_threats()


# -------------------------------------------------
# CALCULATE HEALTH SCORE
# -------------------------------------------------

score = calculate_health_score(alerts)

status = health_status(score)


# -------------------------------------------------
# CREATE FINAL RESULT
# -------------------------------------------------

final_result = {
    "total_packets": analyzer.packet_count,
    "alerts": alerts,
    "health_score": score,
    "health_status": status
}


# -------------------------------------------------
# DISPLAY RESULTS
# -------------------------------------------------

print()
print("================================")
print("       NETWORK IDS RESULTS")
print("================================")

print("Total Packets:", final_result["total_packets"])

print()
print("Detected Threats:")

for alert in final_result["alerts"]:

    print(
        "-",
        alert["type"],
        "| Source:",
        alert["source"],
        "| Severity:",
        alert["severity"]
    )


print()
print("Health Score:", final_result["health_score"])

print("Health Status:", final_result["health_status"])


# -------------------------------------------------
# SAVE RESULTS
# -------------------------------------------------

with open("person2_security/ids_output.json", "w") as file:

    json.dump(final_result, file, indent=4)


print()
print("Results saved to person2_security/ids_output.json")
print("================================")