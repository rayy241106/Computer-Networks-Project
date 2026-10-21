
"""Safe IDS demo using synthetic records only.
No packets are sent onto the real network.
"""

from datetime import datetime, timedelta
import json

from ids_rules import (
    detect_icmp_network_sweep,
    detect_icmp_request_flood,
    detect_arp_discovery_burst,
    detect_tcp_multi_port_probe,
    detect_tcp_handshake_anomaly,
)

BASE_TIME = datetime(2026, 10, 21, 10, 0, 0)


def make_record(
    packet_id,
    protocol,
    event,
    source_ip,
    destination_ip,
    timestamp,
    **extra,
):
    return {
        "packet_id": packet_id,
        "segment_id": 1,
        "timestamp": timestamp,
        "protocol": protocol,
        "event": event,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": extra.get("source_port"),
        "destination_port": extra.get("destination_port"),
        "packet_type": extra.get("packet_type", event),
        "arp_target_ip": extra.get("arp_target_ip"),
        "tcp_flags": extra.get("tcp_flags", ""),
        "transmitter_id": extra.get("transmitter_id", ""),
        "receiver_id": extra.get("receiver_id", ""),
    }


def run_demo(name, records, rules):
    print("\n" + "=" * 65)
    print(f"DEMO SCENARIO: {name}")
    print(f"Synthetic records generated: {len(records)}")
    print("-" * 65)

    total_alerts = 0

    for rule_name, rule in rules:
        try:
            alerts = rule(records)
            print(f"{rule_name}: {len(alerts)} alert(s)")

            for alert in alerts:
                print("  ALERT:", json.dumps(alert, default=str))

            total_alerts += len(alerts)
        except Exception as error:
            print(f"{rule_name}: ERROR - {error}")

    print(
        f"RESULT: {'DETECTED' if total_alerts else 'NO ALERT'} "
        f"({total_alerts} alert(s))"
    )


# 1. ICMP flood: repeated requests to one destination.
icmp_flood = [
    make_record(
        i + 1, "ICMP", "ICMP_ECHO_REQUEST",
        "192.168.10.50", "192.168.30.20",
        BASE_TIME + timedelta(milliseconds=i * 100),
        packet_type="ICMP_ECHO_REQUEST",
    )
    for i in range(30)
]

# 2. ICMP sweep: one source contacts many destinations.
icmp_sweep = [
    make_record(
        100 + i, "ICMP", "ICMP_ECHO_REQUEST",
        "192.168.10.50", f"192.168.30.{i + 10}",
        BASE_TIME + timedelta(milliseconds=i * 100),
        packet_type="ICMP_ECHO_REQUEST",
    )
    for i in range(12)
]

# 3. ARP discovery: many distinct target IPs.
arp_discovery = [
    make_record(
        200 + i, "ARP", "ARP_REQUEST",
        "192.168.10.50", "192.168.10.255",
        BASE_TIME + timedelta(milliseconds=i * 100),
        packet_type="ARP_REQUEST",
        arp_target_ip=f"192.168.10.{i + 1}",
    )
    for i in range(12)
]

# 4. TCP multi-port probe: one source checks many ports.
tcp_probe = [
    make_record(
        300 + i, "TCP", "TCP_SYN",
        "192.168.10.50", "192.168.30.20",
        BASE_TIME + timedelta(milliseconds=i * 100),
        source_port=40000 + i,
        destination_port=20 + i,
        tcp_flags="SYN",
    )
    for i in range(12)
]

# 5. TCP handshake anomaly: repeated SYNs on the same tuple,
# with no matching SYN-ACK or final ACK records.
tcp_handshake = [
    make_record(
        400 + i, "TCP", "TCP_SYN",
        "192.168.10.50", "192.168.30.20",
        BASE_TIME + timedelta(milliseconds=i * 100),
        source_port=41000,
        destination_port=443,
        tcp_flags="SYN",
    )
    for i in range(12)
]

run_demo(
    "ICMP request flood",
    icmp_flood,
    [("ICMP request flood", detect_icmp_request_flood)],
)

run_demo(
    "ICMP network sweep",
    icmp_sweep,
    [("ICMP network sweep", detect_icmp_network_sweep)],
)

run_demo(
    "ARP discovery burst",
    arp_discovery,
    [("ARP discovery burst", detect_arp_discovery_burst)],
)

run_demo(
    "TCP multi-port probe",
    tcp_probe,
    [("TCP multi-port probe", detect_tcp_multi_port_probe)],
)

run_demo(
    "TCP handshake anomaly",
    tcp_handshake,
    [("TCP handshake anomaly", detect_tcp_handshake_anomaly)],
)
