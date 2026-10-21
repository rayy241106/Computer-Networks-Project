
import unittest

from ids_rules import (
    detect_icmp_network_sweep,
    detect_icmp_request_flood,
    detect_icmp_response_imbalance,
    detect_arp_discovery_burst,
    detect_tcp_multi_port_probe,
    detect_tcp_handshake_anomaly,
)


def icmp_request(i, src, dst):
    return {
        "packet_id": str(i),
        "protocol": "ICMP",
        "packet_type": "ICMP_EchoRequest",
        "source_ip": src,
        "destination_ip": dst,
    }


def icmp_reply(i, src, dst):
    return {
        "packet_id": str(i),
        "protocol": "ICMP",
        "packet_type": "ICMP_EchoReply",
        "source_ip": src,
        "destination_ip": dst,
    }


def arp_request(i, src, target):
    return {
        "packet_id": str(i),
        "protocol": "ARP",
        "packet_type": "ARP_Request",
        "source_ip": src,
        "destination_ip": "255.255.255.255",
        "arp_sender_ip": src,
        "arp_target_ip": target,
    }


def tcp_syn(i, src, dst, sport, dport):
    return {
        "packet_id": str(i),
        "protocol": "TCP",
        "packet_type": "TCP_SYN",
        "source_ip": src,
        "destination_ip": dst,
        "source_port": sport,
        "destination_port": dport,
        "tcp_flags": "SYN",
        "is_syn": True,
        "is_ack": False,
    }


class TestNewIDSRules(unittest.TestCase):

    def test_icmp_network_sweep_detects_many_destinations(self):
        records = [
            icmp_request(i, "192.168.10.10", f"192.168.20.{i}")
            for i in range(1, 6)
        ]
        alerts = detect_icmp_network_sweep(records)
        self.assertTrue(any(
            a["rule_id"] == "ICMP_NETWORK_SWEEP" for a in alerts
        ))

    def test_icmp_flood_detects_repeated_requests(self):
        records = [
            icmp_request(i, "192.168.10.10", "192.168.20.10")
            for i in range(1, 21)
        ]
        alerts = detect_icmp_request_flood(records)
        self.assertTrue(any(
            a["rule_id"] == "ICMP_REQUEST_FLOOD" for a in alerts
        ))

    def test_icmp_response_imbalance_detects_missing_replies(self):
        records = [
            icmp_request(i, "192.168.10.10", "192.168.20.10")
            for i in range(1, 11)
        ]
        alerts = detect_icmp_response_imbalance(records)
        self.assertTrue(any(
            a["rule_id"] == "ICMP_RESPONSE_IMBALANCE"
            for a in alerts
        ))

    def test_arp_discovery_detects_many_explicit_targets(self):
        records = [
            arp_request(i, "192.168.10.10", f"192.168.10.{i}")
            for i in range(1, 6)
        ]
        alerts = detect_arp_discovery_burst(records)
        self.assertTrue(any(
            a["rule_id"] == "ARP_DISCOVERY_BURST" for a in alerts
        ))

    def test_tcp_multi_port_probe_detects_many_ports(self):
        records = [
            tcp_syn(
                i, "192.168.10.10", "192.168.30.20",
                40000 + i, 80 + i
            )
            for i in range(1, 6)
        ]
        alerts = detect_tcp_multi_port_probe(records)
        self.assertTrue(any(
            a["rule_id"] == "TCP_MULTI_PORT_PROBE" for a in alerts
        ))

    def test_tcp_handshake_anomaly_detects_unmatched_syns(self):
        records = [
            tcp_syn(
                i, "192.168.10.10", "192.168.30.20",
                40000, 443
            )
            for i in range(1, 6)
        ]
        alerts = detect_tcp_handshake_anomaly(records)
        self.assertTrue(any(
            a["rule_id"] == "TCP_HANDSHAKE_ANOMALY"
            for a in alerts
        ))

    def test_small_normal_sample_does_not_trigger_thresholds(self):
        records = [
            icmp_request(1, "192.168.10.10", "192.168.20.10"),
            icmp_reply(2, "192.168.20.10", "192.168.10.10"),
            arp_request(
                3, "192.168.10.10", "192.168.10.1"
            ),
            tcp_syn(
                4, "192.168.10.10", "192.168.30.20",
                40001, 443
            ),
        ]

        detectors = [
            detect_icmp_network_sweep,
            detect_icmp_request_flood,
            detect_icmp_response_imbalance,
            detect_arp_discovery_burst,
            detect_tcp_multi_port_probe,
            detect_tcp_handshake_anomaly,
        ]

        for detector in detectors:
            with self.subTest(rule=detector.__name__):
                self.assertEqual(detector(records), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
