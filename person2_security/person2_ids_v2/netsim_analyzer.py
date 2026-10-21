
"""Window-based analyzer and JSON exporter for the NetSim IDS project."""

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from ids_rules import (
    detect_icmp_network_sweep,
    detect_icmp_request_flood,
    detect_icmp_response_imbalance,
    detect_arp_discovery_burst,
    detect_tcp_multi_port_probe,
    detect_tcp_handshake_anomaly,
)

WINDOW_SECONDS = 10

RULES = (
    detect_icmp_network_sweep,
    detect_icmp_request_flood,
    detect_icmp_response_imbalance,
    detect_arp_discovery_burst,
    detect_tcp_multi_port_probe,
    detect_tcp_handshake_anomaly,
)


def _timestamp_epoch(value):
    if isinstance(value, datetime):
        return value.timestamp()

    if isinstance(value, (int, float)):
        return float(value)

    if value:
        try:
            return datetime.fromisoformat(str(value)).timestamp()
        except (ValueError, TypeError):
            return None

    return None


def _summary(records):
    protocol_counts = defaultdict(int)
    packets_per_source = defaultdict(int)
    packets_per_destination = defaultdict(int)

    for record in records:
        protocol = str(record.get("protocol") or "UNKNOWN").upper()
        source = str(record.get("source_ip") or "")
        destination = str(record.get("destination_ip") or "")

        protocol_counts[protocol] += 1

        if source:
            packets_per_source[source] += 1

        if destination:
            packets_per_destination[destination] += 1

    return {
        "packet_count": len(records),
        "protocol_counts": dict(protocol_counts),
        "packets_per_source": dict(packets_per_source),
        "packets_per_destination": dict(packets_per_destination),
    }


def analyze_records(records, window_seconds=WINDOW_SECONDS):
    """Run all IDS rules on records grouped into fixed time windows."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero")

    timed_records = []

    for record in records:
        epoch = _timestamp_epoch(record.get("timestamp"))
        if epoch is not None:
            timed_records.append((epoch, record))

    if not timed_records:
        return {
            "window_count": 0,
            "total_records": len(records),
            "windows": [],
            "alerts": [],
        }

    first_epoch = min(epoch for epoch, _ in timed_records)
    base_epoch = (first_epoch // window_seconds) * window_seconds

    grouped = defaultdict(list)

    for epoch, record in timed_records:
        index = int((epoch - base_epoch) // window_seconds)
        grouped[index].append(record)

    windows = []
    all_alerts = []

    for index in sorted(grouped):
        window_records = grouped[index]
        window_start = base_epoch + index * window_seconds
        window_alerts = []

        for rule in RULES:
            for alert in rule(window_records):
                enriched_alert = dict(alert)
                enriched_alert["window_index"] = index
                enriched_alert["window_start_epoch"] = window_start
                window_alerts.append(enriched_alert)

        windows.append({
            "window_index": index,
            "window_start_epoch": window_start,
            "window_seconds": window_seconds,
            "summary": _summary(window_records),
            "alerts": window_alerts,
        })

        all_alerts.extend(window_alerts)

    return {
        "window_count": len(windows),
        "total_records": len(records),
        "windows": windows,
        "alerts": all_alerts,
    }


def save_analysis_json(result, output_path):
    """Save analysis results to a JSON file."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as output_file:
        json.dump(result, output_file, indent=2, default=str)

    return str(output_path)
