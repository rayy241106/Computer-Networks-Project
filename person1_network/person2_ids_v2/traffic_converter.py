
import csv
import re
from datetime import datetime, timedelta


INVALID_VALUES = {"", "N/A", "NA", "NONE", "-"}


def _get(row, *names, default=""):
    """Return the first matching, non-empty CSV field."""
    for name in names:
        value = row.get(name)
        if value is not None and str(value).strip().upper() not in INVALID_VALUES:
            return str(value).strip()
    return default


def _normalise_event(value):
    return str(value or "").strip()


def _get_protocol(event, packet_type=""):
    """Infer protocol from NetSim event and packet-type fields."""
    event_upper = event.upper()
    packet_upper = packet_type.upper()

    if "ARP" in event_upper:
        return "ARP"
    if "ICMP" in event_upper:
        return "ICMP"
    if "TCP" in event_upper or event_upper in {
        "SYN", "SYNACK", "SYN_ACK", "FIN"
    }:
        return "TCP"
    if "UDP" in event_upper:
        return "UDP"
    if "CBR" in event_upper:
        return "CBR"
    if "CONTROL_PACKET" in packet_upper:
        return "CONTROL"
    return "UNKNOWN"


def _parse_timestamp(row):
    """Read the first usable NetSim timestamp in microseconds."""
    columns = (
        "PHY_LAYER_START_TIME(µS)",
        "PHY_LAYER_ARRIVAL_TIME(µS)",
        "NW_LAYER_ARRIVAL_TIME(µS)",
        "MAC_LAYER_ARRIVAL_TIME(µS)",
        "TRX_LAYER_ARRIVAL_TIME(µS)",
        "APP_LAYER_ARRIVAL_TIME(µS)",
    )

    for column in columns:
        raw = _get(row, column)
        if raw:
            try:
                return float(raw)
            except (TypeError, ValueError):
                pass

    return None


def _truthy(value):
    return str(value or "").strip().lower() in {
        "1", "true", "yes", "y"
    }


def _parse_address(value):
    """
    Parse an address such as 192.168.10.10:82.
    Returns (IP, port). If no valid port is present, returns (IP, None).
    """
    value = str(value or "").strip()

    if value.upper() in INVALID_VALUES:
        return "", None

    match = re.fullmatch(r"(.+):(\d+)", value)
    if match:
        ip = match.group(1).strip()
        try:
            port = int(match.group(2))
        except ValueError:
            port = None

        if 0 <= port <= 65535:
            return ip, port

    return value, None


def _parse_optional_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def load_csv_records(csv_file):
    """
    Convert a NetSim Packet Trace CSV into IDS records.

    Ports are extracted from LOCAL_ADDRESS and REMOTE_ADDRESS when
    those fields contain IP:port values. ARP targets remain unknown
    unless an explicit target field is available in the source CSV.
    """
    with open(csv_file, "r", encoding="cp1252", newline="") as file:
        rows = list(csv.DictReader(file))

    timestamps = [
        timestamp
        for row in rows
        if (timestamp := _parse_timestamp(row)) is not None
    ]

    minimum_time = min(timestamps) if timestamps else 0.0
    origin = datetime(2000, 1, 1)

    records = []

    for row in rows:
        event = _normalise_event(
            _get(row, "CONTROL_PACKET_TYPE/APP_NAME", "APP_NAME")
        )
        packet_type = _get(row, "PACKET_TYPE")
        protocol = _get_protocol(event, packet_type)

        local_address = _get(row, "LOCAL_ADDRESS")
        remote_address = _get(row, "REMOTE_ADDRESS")

        local_ip, local_port = _parse_address(local_address)
        remote_ip, remote_port = _parse_address(remote_address)

        source_ip = _get(row, "SOURCE_IP")
        destination_ip = _get(row, "DESTINATION_IP")

        # LOCAL_ADDRESS is the source endpoint in the supplied TCP samples.
        # Use endpoint IPs only as a fallback if explicit IP columns are absent.
        if not source_ip:
            source_ip = local_ip
        if not destination_ip:
            destination_ip = remote_ip

        # Prefer endpoint ports from LOCAL_ADDRESS / REMOTE_ADDRESS.
        source_port = _parse_optional_int(
            _get(row, "SOURCE_PORT", "SRC_PORT")
        )
        destination_port = _parse_optional_int(
            _get(row, "DESTINATION_PORT", "DEST_PORT")
        )

        if source_port is None:
            source_port = local_port
        if destination_port is None:
            destination_port = remote_port

        timestamp_us = _parse_timestamp(row)
        if timestamp_us is None:
            timestamp = origin
        else:
            timestamp = origin + timedelta(
                microseconds=max(0.0, timestamp_us - minimum_time)
            )

        is_syn = _truthy(_get(row, "isSyn")) or event.upper() == "TCP_SYN"
        is_ack = _truthy(_get(row, "isAck")) or event.upper() in {
            "TCP_ACK", "TCP_SYNACK", "TCP_SYN_ACK"
        }
        is_fin = _truthy(_get(row, "isFin")) or "FIN" in event.upper()

        flags = []
        if is_syn:
            flags.append("SYN")
        if is_ack:
            flags.append("ACK")
        if is_fin:
            flags.append("FIN")

        explicit_arp_target = _get(
            row, "ARP_TARGET_IP", "ARP_TARGET", "TARGET_IP"
        )
        arp_sender = _get(row, "ARP_SENDER_IP", default=source_ip)

        records.append({
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "packet_type": event or packet_type,
            "control_packet_type": event,
            "source_port": source_port,
            "destination_port": destination_port,
            "local_address": local_address,
            "remote_address": remote_address,
            "tcp_flags": " ".join(flags),
            "is_syn": is_syn,
            "is_ack": is_ack,
            "is_fin": is_fin,
            "packet_id": _get(row, "PACKET_ID"),
            "segment_id": _get(row, "SEGMENT_ID"),
            "packet_status": _get(row, "PACKET_STATUS", default=""),
            "transmitter_id": _get(row, "TRANSMITTER_ID"),
            "receiver_id": _get(row, "RECEIVER_ID"),
            "source_id": _get(row, "SOURCE_ID"),
            "destination_id": _get(row, "DESTINATION_ID"),
            "gateway_ip": _get(row, "GATEWAY_IP"),
            "next_hop_ip": _get(row, "NEXT_HOP_IP"),
            "arp_sender_ip": arp_sender if protocol == "ARP" else "",
            "arp_target_ip": explicit_arp_target if protocol == "ARP" else "",
        })

    return records
