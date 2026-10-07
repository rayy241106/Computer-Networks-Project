from collections import defaultdict
from ids_rules import IDS_RULES


class NetworkAnalyzer:

    def __init__(self):
        self.packet_count = 0
        self.source_packets = defaultdict(int)
        self.destination_ports = defaultdict(set)
        self.icmp_count = defaultdict(int)
        self.syn_count = defaultdict(int)

    def process_packet(self, packet):

        self.packet_count += 1

        if not packet:
            return

        source = packet.get("src")
        destination = packet.get("dst")
        protocol = packet.get("protocol")
        destination_port = packet.get("dst_port")

        if source:
            self.source_packets[source] += 1

        if source and destination_port:
            self.destination_ports[source].add(destination_port)

        if source and protocol == "ICMP":
            self.icmp_count[source] += 1

        if source and protocol == "TCP_SYN":
            self.syn_count[source] += 1

    def detect_threats(self):

        alerts = []

        # Rule 1: High packet rate
        for source, count in self.source_packets.items():

            if count > IDS_RULES["HIGH_PACKET_RATE"]["threshold"]:

                alerts.append({
                    "type": "HIGH_PACKET_RATE",
                    "source": source,
                    "severity": "HIGH",
                    "message": "Abnormally high packet rate detected"
                })

        # Rule 2: Port scan
        for source, ports in self.destination_ports.items():

            if len(ports) > IDS_RULES["PORT_SCAN"]["threshold"]:

                alerts.append({
                    "type": "PORT_SCAN",
                    "source": source,
                    "severity": "HIGH",
                    "message": "Possible port scanning detected"
                })

        # Rule 3: ICMP flood
        for source, count in self.icmp_count.items():

            if count > IDS_RULES["ICMP_FLOOD"]["threshold"]:

                alerts.append({
                    "type": "ICMP_FLOOD",
                    "source": source,
                    "severity": "MEDIUM",
                    "message": "Possible ICMP flood detected"
                })

        # Rule 4: SYN flood
        for source, count in self.syn_count.items():

            if count > IDS_RULES["SYN_FLOOD"]["threshold"]:

                alerts.append({
                    "type": "SYN_FLOOD",
                    "source": source,
                    "severity": "HIGH",
                    "message": "Possible SYN flood detected"
                })

        return alerts

    def get_results(self):

        alerts = self.detect_threats()

        return {
            "total_packets": self.packet_count,
            "alerts": alerts
        }