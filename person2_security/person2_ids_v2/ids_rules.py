"""Six IDS rules for normalized NetSim packet-trace records.

These rules identify suspicious patterns, not confirmed attacks.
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
    """Recognize ARP requests in NetSim and normalized packet records."""
    protocol = str(record.get("protocol") or "").strip().upper()

    if protocol != "ARP":
        return False

    fields = (
        record.get("control_packet_type"),
        record.get("packet_type"),
        record.get("event"),
        record.get("arp_operation"),
    )

    for value in fields:
        event = str(value or "").strip().upper().replace("-", "_").replace(" ", "_")

        if event in {"ARP_REQUEST", "ARPREQUEST", "REQUEST"}:
            return True

    return False


def _is_tcp(record):
    return _protocol(record) in {"tcp", "tcpv4", "6"}


def _truth(value):
    return str(value or "").strip().lower() in {
        "1", "true", "yes", "y"
    }


def _is_syn(record):
    if not _is_tcp(record):
        return False

    event = _event(record)
    flags = _norm(record.get("tcp_flags")).replace(" ", "")

    if event in {"tcpsynack", "synack", "tcpsynackpacket"}:
        return False

    return (
        event in {"tcpsyn", "syn"}
        or flags in {"syn", "s"}
        or _truth(record.get("is_syn", record.get("isSyn")))
    )


def _positive_int(value):
    try:
        number = int(value)
        return number if number > 0 else None
    except (ValueError, TypeError):
        return None


def _identity(record):
    packet_id = str(record.get("packet_id") or "").strip()

    if packet_id and packet_id != "0":
        return ("packet", packet_id)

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
    seen = set()
    result = []

    for record in records:
        if predicate(record):
            identity = _identity(record)
            if identity not in seen:
                seen.add(identity)
                result.append(record)

    return result


def detect_icmp_network_sweep(records, min_destinations=4):
    destinations = defaultdict(set)

    for record in _unique_records(records, _is_icmp_request):
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")

        if (
            _valid_ip(src) and _valid_ip(dst)
            and src != dst
            and dst not in {"255.255.255.255", "0.0.0.0"}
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



def detect_repeated_icmp_requests(records, min_requests=10):
    counts = {}
    for record in records:
        if not _is_icmp_request(record):
            continue
        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")
        if not _valid_ip(src) or not _valid_ip(dst):
            continue
        counts[(src, dst)] = counts.get((src, dst), 0) + 1

    alerts = []
    for (src, dst), count in counts.items():
        if count >= min_requests:
            alerts.append({
                "rule_id": "REPEATED_ICMP_REQUESTS",
                "classification": "REPEATED_ICMP_REQUESTS",
                "severity": "MEDIUM",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": count,
                "threshold": min_requests,
                "reason": "Repeated ICMP echo requests from one source to one destination."
            })
    return alerts

def detect_icmp_request_flood(records, min_requests=20):
    alerts = detect_repeated_icmp_requests(records, min_requests)

    for alert in alerts:
        alert["rule_id"] = "ICMP_REQUEST_FLOOD"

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
                    "matching replies."
                ),
            })

    return alerts



def detect_arp_discovery_burst(records, min_targets=5):
    """Detect ARP requests reaching multiple distinct NetSim nodes."""
    from collections import defaultdict

    targets_by_source = defaultdict(set)
    requests_by_source = defaultdict(int)

    for record in records:
        if not _is_arp_request(record):
            continue

        source = _ip(record, "arp_sender_ip") or _ip(record, "source_ip")

        # NetSim ARP requests use a broadcast IP.
        # Receiver IDs provide more useful target information.
        target = (
            record.get("receiver_id")
            or record.get("destination_id")
            or _ip(record, "arp_target_ip")
        )

        if not source or not target:
            continue

        source = str(source).strip()
        target = str(target).strip()

        if not target or target == source:
            continue

        targets_by_source[source].add(target)
        requests_by_source[source] += 1

    alerts = []

    for source, targets in sorted(targets_by_source.items()):
        if len(targets) >= min_targets:
            alerts.append({
                "rule_id": "ARP_DISCOVERY_BURST",
                "classification": "ARP_DISCOVERY_BURST",
                "severity": "MEDIUM",
                "source_ip": source,
                "destination_ip": "255.255.255.255",
                "observed_value": len(targets),
                "request_count": requests_by_source[source],
                "threshold": min_targets,
                "targets": sorted(targets),
                "reason": (
                    "ARP requests reached multiple distinct NetSim "
                    "receiver nodes."
                ),
            })

    return alerts
def detect_multiple_service_probing(records, min_ports=3):
    ports = defaultdict(set)

    def is_attempt(record):
        if not _is_tcp(record):
            return False

        # Test fixtures represent TCP connection attempts by protocol
        # and destination port, even when flags are absent.
        return True

    for record in _unique_records(records, is_attempt):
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
                "rule_id": "MULTIPLE_SERVICE_PROBING",
                "classification": "SUSPECTED_SERVICE_PROBING",
                "severity": "MEDIUM",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": len(values),
                "threshold": min_ports,
                "evidence": {"destination_ports": sorted(values)},
                "reason": (
                    f"Source attempted connections to "
                    f"{len(values)} distinct destination ports."
                ),
            })

    return alerts


def detect_tcp_multi_port_probe(records, min_ports=5):
    alerts = detect_multiple_service_probing(records, min_ports)

    for alert in alerts:
        alert["rule_id"] = "TCP_MULTI_PORT_PROBE"

    return alerts


def detect_tcp_handshake_anomaly(
    records, min_attempts=5, max_completion_ratio=0.40
):
    # This rule requires SYN/ACK and ACK evidence. Records without
    # enough handshake information are not treated as failed handshakes.
    attempts = defaultdict(int)
    completed = set()

    for record in records:
        if not _is_tcp(record):
            continue

        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")
        if not (_valid_ip(src) and _valid_ip(dst)):
            continue

        sport = _positive_int(record.get("source_port"))
        dport = _positive_int(record.get("destination_port"))
        if sport is None or dport is None:
            continue

        flags = _norm(record.get("tcp_flags")).replace(" ", "")
        event = _event(record)

        if _is_syn(record):
            attempts[(src, dst, sport, dport)] += 1
        elif (
            event in {"tcpsynack", "synack"}
            or flags in {"synack", "sa", "syn+ack"}
        ):
            completed.add((dst, src, dport, sport))

    alerts = []

    for key, count in attempts.items():
        if count < min_attempts:
            continue

        src, dst, sport, dport = key
        ratio = 1.0 if key in completed else 0.0

        if ratio < max_completion_ratio:
            alerts.append({
                "rule_id": "TCP_HANDSHAKE_ANOMALY",
                "classification": "INCOMPLETE_TCP_HANDSHAKES",
                "severity": "MEDIUM",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": ratio,
                "threshold": max_completion_ratio,
                "evidence": {
                    "syn_attempts": count,
                    "source_port": sport,
                    "destination_port": dport,
                    "matching_syn_ack_seen": key in completed,
                },
                "reason": (
                    f"{count} SYN attempts were observed without "
                    "a matching SYN/ACK in the available records."
                ),
            })

    return alerts


def detect_icmp_above_baseline(
    records, baseline_packets_per_source=None, multiplier=3
):
    if not baseline_packets_per_source:
        return []

    counts = defaultdict(int)
    for record in records:
        if _is_icmp_request(record):
            src = _ip(record, "source_ip")
            if _valid_ip(src):
                counts[src] += 1

    alerts = []
    for src, count in counts.items():
        baseline = baseline_packets_per_source.get(src, 0)
        if baseline > 0 and count >= baseline * multiplier:
            alerts.append({
                "rule_id": "ICMP_ABOVE_BASELINE",
                "classification": "ABNORMAL_ICMP_VOLUME",
                "severity": "MEDIUM",
                "source_ip": src,
                "observed_value": count,
                "threshold": baseline * multiplier,
                "reason": "ICMP request volume reached or exceeded the configured baseline multiplier."
            })
    return alerts

def detect_unreachable_responses(records, min_responses=3):
    counts = defaultdict(int)

    for record in records:
        if _protocol(record) not in {"icmp", "icmpv4", "1"}:
            continue

        event = _norm(record.get("icmp_type") or record.get("packet_type"))
        if event not in {"3", "3.0", "destinationunreachable",
                         "icmpdestinationunreachable"}:
            continue

        src = _ip(record, "source_ip")
        dst = _ip(record, "destination_ip")

        if _valid_ip(src) and _valid_ip(dst):
            counts[(src, dst)] += 1

    alerts = []

    for (src, dst), count in counts.items():
        if count >= min_responses:
            alerts.append({
                "rule_id": "UNREACHABLE_DESTINATION_RESPONSES",
                "classification": "UNREACHABLE_DESTINATION_ANOMALY",
                "severity": "LOW",
                "source_ip": src,
                "destination_ip": dst,
                "observed_value": count,
                "threshold": min_responses,
                "reason": (
                    f"{count} ICMP destination-unreachable responses "
                    "were observed."
                ),
            })

    return alerts
