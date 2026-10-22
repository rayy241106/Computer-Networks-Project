
import unittest
from health_score import calculate_health_score

from ids_rules import (
    detect_icmp_network_sweep,
    detect_repeated_icmp_requests,
    detect_arp_discovery_burst,
    detect_multiple_service_probing,
    detect_icmp_above_baseline,
    detect_unreachable_responses,
)


def icmp_request(source, destination):
    return {
        "source_ip": source,
        "destination_ip": destination,
        "protocol": "ICMP",
        "icmp_type": "8",
        "icmp_code": "0",
    }


def arp_request(source, target):
    return {
        "source_ip": source,
        "destination_ip": "255.255.255.255",
        "protocol": "ARP",
        "arp_operation": "request",
        "arp_sender_ip": source,
        "arp_target_ip": target,
    }


def tcp_attempt(source, destination, port):
    return {
        "source_ip": source,
        "destination_ip": destination,
        "protocol": "TCP",
        "destination_port": port,
    }


def unreachable_response(source, destination, code="1"):
    return {
        "source_ip": source,
        "destination_ip": destination,
        "protocol": "ICMP",
        "icmp_type": "3",
        "icmp_code": code,
    }


class TestSixIDSRules(unittest.TestCase):

    def test_rule1_icmp_network_sweep_detected(self):
        records = [
            icmp_request("10.0.0.1", f"10.0.0.{i}")
            for i in range(2, 6)
        ]

        alerts = detect_icmp_network_sweep(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["rule_id"], "ICMP_NETWORK_SWEEP"
        )
        self.assertEqual(alerts[0]["observed_value"], 4)

    def test_rule1_fewer_destinations_no_alert(self):
        records = [
            icmp_request("10.0.0.1", "10.0.0.2"),
            icmp_request("10.0.0.1", "10.0.0.3"),
            icmp_request("10.0.0.1", "10.0.0.3"),
        ]

        self.assertEqual(detect_icmp_network_sweep(records), [])

    def test_rule2_repeated_icmp_detected(self):
        records = [
            icmp_request("10.0.0.1", "10.0.0.2")
            for _ in range(10)
        ]

        alerts = detect_repeated_icmp_requests(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["rule_id"], "REPEATED_ICMP_REQUESTS"
        )
        self.assertEqual(alerts[0]["observed_value"], 10)

    def test_rule2_nine_requests_no_alert(self):
        records = [
            icmp_request("10.0.0.1", "10.0.0.2")
            for _ in range(9)
        ]

        self.assertEqual(
            detect_repeated_icmp_requests(records), []
        )

    def test_rule3_arp_discovery_detected(self):
        records = [
            arp_request("10.0.0.1", f"10.0.0.{i}")
            for i in range(2, 7)
        ]

        alerts = detect_arp_discovery_burst(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["rule_id"], "ARP_DISCOVERY_BURST"
        )
        self.assertEqual(alerts[0]["observed_value"], 5)

    def test_rule3_four_targets_no_alert(self):
        records = [
            arp_request("10.0.0.1", f"10.0.0.{i}")
            for i in range(2, 6)
        ]

        self.assertEqual(detect_arp_discovery_burst(records), [])

    def test_rule4_multiple_service_probing_detected(self):
        records = [
            tcp_attempt("10.0.0.1", "10.0.0.10", port)
            for port in (22, 80, 443)
        ]

        alerts = detect_multiple_service_probing(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["rule_id"], "MULTIPLE_SERVICE_PROBING"
        )
        self.assertEqual(alerts[0]["observed_value"], 3)

    def test_rule4_two_ports_no_alert(self):
        records = [
            tcp_attempt("10.0.0.1", "10.0.0.10", port)
            for port in (80, 443)
        ]

        self.assertEqual(
            detect_multiple_service_probing(records), []
        )

    def test_rule5_icmp_three_times_baseline(self):
        records = [
            icmp_request("10.0.0.1", "10.0.0.2")
            for _ in range(30)
        ]

        alerts = detect_icmp_above_baseline(
            records,
            {"10.0.0.1": 10},
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["rule_id"], "ICMP_ABOVE_BASELINE"
        )
        self.assertEqual(alerts[0]["observed_value"], 30)

    def test_rule5_missing_baseline_no_alert(self):
        records = [
            icmp_request("10.0.0.1", "10.0.0.2")
            for _ in range(30)
        ]

        self.assertEqual(
            detect_icmp_above_baseline(records, {}), []
        )

    def test_rule6_unreachable_responses_detected(self):
        records = [
            unreachable_response("10.0.0.254", "10.0.0.1")
            for _ in range(3)
        ]

        alerts = detect_unreachable_responses(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["rule_id"],
            "UNREACHABLE_DESTINATION_RESPONSES",
        )
        self.assertEqual(alerts[0]["observed_value"], 3)

    def test_rule6_two_responses_no_alert(self):
        records = [
            unreachable_response("10.0.0.254", "10.0.0.1")
            for _ in range(2)
        ]

        self.assertEqual(
            detect_unreachable_responses(records), []
        )

    def test_non_echo_icmp_does_not_trigger_sweep(self):
        records = [
            {
                "source_ip": "10.0.0.1",
                "destination_ip": f"10.0.0.{i}",
                "protocol": "ICMP",
                "icmp_type": "0",
            }
            for i in range(2, 8)
        ]

        self.assertEqual(detect_icmp_network_sweep(records), [])
    
    def test_health_score_with_no_alerts(self):
        result = calculate_health_score([])

        self.assertEqual(result["health_score"], 100)
        self.assertEqual(result["status"], "HEALTHY")

    def test_health_score_penalizes_distinct_rules(self):
        alerts = [
            {"rule_id": "ICMP_NETWORK_SWEEP"},
            {"rule_id": "REPEATED_ICMP_REQUESTS"},
        ]

        result = calculate_health_score(alerts)

        self.assertEqual(result["health_score"], 70)
        self.assertEqual(result["status"], "CAUTION")
        self.assertEqual(result["distinct_rules_triggered"], 2)

    def test_repeated_same_rule_is_penalized_once(self):
        alerts = [
            {"rule_id": "ICMP_NETWORK_SWEEP"},
            {"rule_id": "ICMP_NETWORK_SWEEP"},
        ]

        result = calculate_health_score(alerts)

        self.assertEqual(result["health_score"], 85)
        self.assertEqual(result["alerts_count"], 2)
        self.assertEqual(result["distinct_rules_triggered"], 1)

    def test_unknown_rule_does_not_reduce_score(self):
        result = calculate_health_score([
            {"rule_id": "UNKNOWN_RULE"}
        ])

        self.assertEqual(result["health_score"], 100)
        self.assertEqual(
            result["unknown_rule_ids"], ["UNKNOWN_RULE"]
        )



if __name__ == "__main__":
    unittest.main(verbosity=2)
