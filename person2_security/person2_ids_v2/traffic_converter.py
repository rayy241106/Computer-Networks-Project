import csv
import re
from datetime import datetime, timedelta
from pathlib import Path


def _get(row, *names, default=""):
    """Return the first non-empty matching column value."""
    normalized = {
        str(key).strip().upper(): value
        for key, value in row.items()
        if key is not None
    }

    for name in names:
        value = normalized.get(name.strip().upper(), "")
        if value is not None and str(value).strip() not in ("", "N/A", "-"):
            return str(value).strip()

    return default


def _parse_number(value):
    try:
        return float(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def _parse_timestamp(row):
    columns = (
        "PHY_LAYER_START_TIME(µS)",
        "PHY_LAYER_ARRIVAL_TIME(µS)",
        "NW_LAYER_ARRIVAL_TIME(µS)",
        "MAC_LAYER_ARRIVAL_TIME(µS)",
        "TRX_LAYER_ARRIVAL_TIME(µS)",
        "APP_LAYER_ARRIVAL_TIME(µS)",
    )

    for column in columns:
        number = _parse_number(_get(row, column))

        if number is not None and number >= 0:
            return datetime(2000, 1, 1) + timedelta(
                microseconds=number
            )

    return None


def _get_protocol(packet_type, event):
    text = f"{packet_type} {event}".upper()

    if "ARP" in text:
        return "ARP"
    if "ICMP" in text or "ECHO" in text:
        return "ICMP"
    if "TCP" in text or re.search(r"\b(SYN|ACK|FIN)\b", text):
        return "TCP"
    if "UDP" in text:
        return "UDP"
    if "CBR" in text:
        return "CBR"

    return "UNKNOWN"


def _is_true(value):
    return str(value).strip().lower() in {
        "true", "1", "yes", "y"
    }


def load_csv_records(csv_file):
    """Load NetSim packet-trace records for IDS analysis."""
    csv_file = Path(csv_file)

    with csv_file.open(
        "r",
        encoding="cp1252",
        newline=""
    ) as handle:
        reader = csv.DictReader(handle)
        records = []

        for row in reader:
            packet_type = _get(row, "PACKET_TYPE")
            event = _get(
                row,
                "CONTROL_PACKET_TYPE/APP_NAME",
                "CONTROL_PACKET_TYPE",
                "APP_NAME"
            )

            protocol = _get_protocol(packet_type, event)
            timestamp = _parse_timestamp(row)

            source_ip = _get(row, "SOURCE_IP")
            destination_ip = _get(row, "DESTINATION_IP")

            transmitter_id = _get(row, "TRANSMITTER_ID")
            receiver_id = _get(row, "RECEIVER_ID")
            source_id = _get(row, "SOURCE_ID")
            destination_id = _get(row, "DESTINATION_ID")

            flags = _get(row, "TCP_FLAGS", "FLAGS").upper()

            is_syn = (
                _is_true(_get(row, "ISSYN"))
                or flags == "SYN"
                or flags.startswith("SYN ")
            )
            is_ack = (
                _is_true(_get(row, "ISACK"))
                or "ACK" in flags.split()
            )
            is_fin = (
                _is_true(_get(row, "ISFIN"))
                or "FIN" in flags.split()
            )

            record = {
                "timestamp": timestamp,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "protocol": protocol,
                "packet_type": packet_type,
                "control_packet_type": event,
                "source_port": _get(row, "SOURCE_PORT"),
                "destination_port": _get(row, "DESTINATION_PORT"),
                "tcp_flags": flags,
                "is_syn": is_syn,
                "is_ack": is_ack,
                "is_fin": is_fin,
                "packet_id": _get(row, "PACKET_ID"),
                "segment_id": _get(row, "SEGMENT_ID"),
                "packet_status": _get(row, "PACKET_STATUS"),
                "transmitter_id": transmitter_id,
                "receiver_id": receiver_id,
                "source_id": source_id,
                "destination_id": destination_id,
                "gateway_ip": _get(row, "GATEWAY_IP"),
                "next_hop_ip": _get(row, "NEXT_HOP_IP"),
                "arp_sender_ip": source_ip if protocol == "ARP" else "",
                "arp_target_ip": receiver_id if protocol == "ARP" else "",
            }

            records.append(record)

    return records
