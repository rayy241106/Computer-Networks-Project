
"""Six IDS rules for normalized NetSim packet-trace records.

These rules detect suspicious patterns, not confirmed attacks.
Packet ID zero is treated as a missing ID because this NetSim
trace uses zero for multiple distinct packets.
"""

from collections import defaultdict
from ipaddress import ip_address


def _norm(value):
    return (
        str(value or "")
        .strip()
        .lower()
        .replace("_", " ")
        .replace("-", " ")
    )


def _ip(record, field):
    value = record.get(field)
    return str(value).strip() if value else ""


def _valid_ip(value):
    try:
        ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def _is_broadcast(value):
    return value in {"255.255.255.255", "0.0.0.0"}


def _event(record):
    return _norm(
        record.get("packet_type")
        or record.get("control_packet_type")
        or record.get("icmp_type")
        or record.get("arp_operation")
    ).replace(" ", "")


def _protocol(record):
    return _norm(record.get("protocol")).replace(" ", "")


def _is_icmp_request(record):
    return (
        _protocol(record) in {"icmp", "icmpv4", "1"}
        and _event(record) in {
            "8", "8.0", "echorequest", "icmpechorequest"
        }
    )


def _is_icmp_reply(record):
    return (
        _protocol(record) in {"icmp", "icmpv4", "1"}
        and _event(record) in {
            "0", "0.0", "echoreply", "icmpechoreply"
        }
    )


def _is_arp_request(record):
    return (
        _protocol(record) == "arp"
        and _event(record) in {"arprequest", "request", "1"}
    )


def _is_tcp(record):
    return _protocol(record) in {"tcp", "tcpv4", "6"}


def _truth(value):
    return str(value or "").strip().lower() in {
        "1", "true", "yes"
    }


def _is_syn(record):
    if not _is_tcp(record):
        return False

    event = _event(record)
    flags = _norm(record.get("tcp_flags")).replace(" ", "")

    if event in {"tcpsynack", "synack", "tcpsynackpacket"}:
        return False
    if event in {"tcpsyn", "syn"} or flags in {"syn", "s"}:
        return True

    return _truth(record.get("is_syn", record.get("isSyn")))


def _is_synack(record):
    if not _is_tcp(record):
        return False

    event = _event(record)
    flags = _norm(record.get("tcp_flags")).replace(" ", "")

    return (
        event in {"tcpsynack", "synack", "tcpsynackpacket"}
        or flags in {"synack", "sa", "syn+ack"}
        or (
            _truth(record.get("is_syn", record.get("isSyn")))
            and _truth(record.get("is_ack", record.get("isAck")))
        )
    )


def _is_ack(record):
    if not _is_tcp(record) or _is_syn(record) or _is_synack(record):
        return False

    event = _event(record)
    flags = _norm(record.get("tcp_flags")).replace(" ", "")

    return (
        event in {"tcpack", "ack"}
        or flags == "ack"
        or _truth(record.get("is_ack", record.get("isAck")))
    )


def _positive_int(value):
    try:
        number = int(value)
        return number if number > 0 else None
    except (ValueError, TypeError):
        return None


def _record_identity(record):
    """Use packet IDs only when they are meaningful and nonzero."""
    packet_id = str(record.get("packet_id") or "").strip()
    segment_id = str(record.get("segment_id") or "").strip()

    if packet_id and packet_id != "0":
        return (
            "packet",
            packet_id,
            segment_id,
            _event(record),
            _ip(record, "source_ip"),
            _ip(record, "destination_ip"),
        )

    # A zero/missing ID is not a reliable unique identifier.
    # Include timestamp, endpoints, event and ports instead.
    return (
        "fallback",
        str(record.get("timestamp", "")),
        _protocol(record),
        _event(record),
        _ip(record, "source_ip"),
        _ip(record, "destination_ip"),
        str(record.get("source_port") or ""),
        str(record.get("destination_port") or ""),
        str(record.get("transmitter_id") or ""),
        str(record.get("receiver_id") or ""),
    )


def _unique_records(records, predicate):
    """Deduplicate only records with matching best-effort identities."""
    seen = set()
    result = []

    for record in records:
        if not predicate(record):
            continue

        identity = _record_identity(record)
        if identity in seen:
            continue

        seen.add(identity)
        result.append(record)

    return result


def detect_icmp_network_sweep(records, min_destinations=5):
    destinations = defaultdict(set)

    for record in _unique_records(records, _is_icmp_request):
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")

        if (
            _valid_ip(src) and _valid_ip(dst)
            and src != dst and not _is_broadcast(dst)
        ):
            destinations[src].add(dst)

    alerts = []
    for src, targets in destinations.items():
        if len(targets) >= min_destinations:
            alerts.append({
                "rule_id": "ICMP_NETWORK_SWEEP",
                "classification": "SUSPECTED_NETWORK_DISCOVERY",
                "severity": "MEDIUM",
                "source_ip": src,
                "observed_value": len(targets),
                "threshold": min_destinations,
                "evidence": {"destination_ips": sorted(targets)},
                "reason": (
                    f"Source sent ICMP Echo Requests to "
                    f"{len(targets)} distinct destinations."
                ),
            })
    return alerts


def detect_icmp_request_flood(records, min_requests=20):
    counts = defaultdict(int)

    for record in _unique_records(records, _is_icmp_request):
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")

        if _valid_ip(src) and _valid_ip(dst) and not _is_broadcast(dst):
            counts[(src, dst)] += 1

    alerts = []
    for (src, dst), count in counts.items():
        if count >= min_requests:
            alerts.append({
                "rule_id": "ICMP_REQUEST_FLOOD",
                "classification": "EXCESSIVE_ICMP_ACTIVITY",
                "severity": "MEDIUM",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": count,
                "threshold": min_requests,
                "evidence": {"echo_request_count": count},
                "reason": (
                    f"Source sent {count} Echo Requests to "
                    "one destination in this analysis window."
                ),
            })
    return alerts


def detect_icmp_response_imbalance(
    records, min_requests=10, max_reply_ratio=0.20
):
    requests = defaultdict(int)
    replies = defaultdict(int)

    for record in _unique_records(records, _is_icmp_request):
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")
        if _valid_ip(src) and _valid_ip(dst):
            requests[(src, dst)] += 1

    for record in _unique_records(records, _is_icmp_reply):
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")
        if _valid_ip(src) and _valid_ip(dst):
            replies[(dst, src)] += 1

    alerts = []
    for (src, dst), count in requests.items():
        reply_count = replies.get((src, dst), 0)
        ratio = reply_count / count

        if count >= min_requests and ratio < max_reply_ratio:
            alerts.append({
                "rule_id": "ICMP_RESPONSE_IMBALANCE",
                "classification": "ICMP_RESPONSE_ANOMALY",
                "severity": "MEDIUM",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": round(ratio, 3),
                "threshold": max_reply_ratio,
                "evidence": {
                    "echo_requests": count,
                    "echo_replies": reply_count,
                    "reply_ratio": round(ratio, 3),
                },
                "reason": (
                    f"{count} Echo Requests had {reply_count} "
                    "matching replies in this window."
                ),
            })
    return alerts


def detect_arp_discovery_burst(records, min_targets=5):
    targets = defaultdict(set)

    for record in _unique_records(records, _is_arp_request):
        src = (
            _ip(record, "arp_sender_ip")
            or _ip(record, "source_ip")
        )
        dst = (
            _ip(record, "arp_target_ip")
            or _ip(record, "target_ip")
        )

        if (
            _valid_ip(src) and _valid_ip(dst)
            and src != dst and not _is_broadcast(dst)
        ):
            targets[src].add(dst)

    alerts = []
    for src, values in targets.items():
        if len(values) >= min_targets:
            alerts.append({
                "rule_id": "ARP_DISCOVERY_BURST",
                "classification": "SUSPECTED_LOCAL_DISCOVERY",
                "severity": "MEDIUM",
                "source_ip": src,
                "observed_value": len(values),
                "threshold": min_targets,
                "evidence": {"arp_target_ips": sorted(values)},
                "reason": (
                    f"Host generated ARP requests for "
                    f"{len(values)} distinct target IPs."
                ),
            })
    return alerts


def detect_tcp_multi_port_probe(records, min_ports=5):
    ports = defaultdict(set)

    for record in _unique_records(records, _is_syn):
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")
        port = _positive_int(record.get("destination_port"))

        if (
            _valid_ip(src) and _valid_ip(dst)
            and src != dst and port is not None and port <= 65535
        ):
            ports[(src, dst)].add(port)

    alerts = []
    for (src, dst), values in ports.items():
        if len(values) >= min_ports:
            alerts.append({
                "rule_id": "TCP_MULTI_PORT_PROBE",
                "classification": "SUSPECTED_SERVICE_PROBING",
                "severity": "MEDIUM",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": len(values),
                "threshold": min_ports,
                "evidence": {"destination_ports": sorted(values)},
                "reason": (
                    f"Source sent TCP SYNs to {len(values)} "
                    "distinct destination ports."
                ),
            })
    return alerts


def detect_tcp_handshake_anomaly(
    records, min_attempts=5, max_completion_ratio=0.40
):
    attempts = defaultdict(int)
    synacks = set()
    acks = set()

    for record in _unique_records(records, _is_tcp):
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")
        if not _valid_ip(src) or not _valid_ip(dst):
            continue

        sport = _positive_int(record.get("source_port"))
        dport = _positive_int(record.get("destination_port"))
        if sport is None or dport is None:
            continue

        forward = (src, dst, sport, dport)
        reverse = (dst, src, dport, sport)

        if _is_syn(record):
            attempts[forward] += 1
        elif _is_synack(record):
            synacks.add(reverse)
        elif _is_ack(record):
            acks.add(forward)

    alerts = []
    for key, count in attempts.items():
        if count < min_attempts:
            continue

        completed = key in synacks and key in acks
        ratio = 1.0 if completed else 0.0

        if ratio < max_completion_ratio:
            src, dst, sport, dport = key
            alerts.append({
                "rule_id": "TCP_HANDSHAKE_ANOMALY",
                "classification": "INCOMPLETE_TCP_HANDSHAKES",
                "severity": "MEDIUM",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": round(ratio, 3),
                "threshold": max_completion_ratio,
                "evidence": {
                    "syn_attempts": count,
                    "source_port": sport,
                    "destination_port": dport,
                    "matching_syn_ack_seen": key in synacks,
                    "matching_final_ack_seen": key in acks,
                    "completion_ratio": round(ratio, 3),
                },
                "reason": (
                    f"{count} SYN attempts were observed, but a "
                    "complete handshake was not established from "
                    "the available trace records."
                ),
            })
    return alerts


# Backward-compatible wrappers
def detect_repeated_icmp_requests(records, min_requests=20):
    return detect_icmp_request_flood(records, min_requests)


def detect_multiple_service_probing(records, min_ports=5):
    return detect_tcp_multi_port_probe(records, min_ports)


def detect_icmp_above_baseline(
    records, baseline_packets_per_source=None, multiplier=3
):
    if not baseline_packets_per_source:
        return []

    counts = defaultdict(int)
    for record in _unique_records(records, _is_icmp_request):
        src = _ip(record, "source_ip")
        if _valid_ip(src):
            counts[src] += 1

    alerts = []
    for src, count in counts.items():
        baseline = baseline_packets_per_source.get(src, 0)
        if baseline > 0 and count > baseline * multiplier:
            alerts.append({
                "rule_id": "ICMP_ABOVE_BASELINE",
                "classification": "ABNORMAL_ICMP_VOLUME",
                "severity": "MEDIUM",
                "source_ip": src,
                "observed_value": count,
                "threshold": baseline * multiplier,
                "reason": "ICMP request volume exceeded the supplied baseline.",
            })
    return alerts


def detect_unreachable_responses(records, min_responses=3):
    """No dedicated unreachable-type field is currently normalized."""
    return []
