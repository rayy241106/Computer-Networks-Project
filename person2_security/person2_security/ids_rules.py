IDS_RULES = {
    "HIGH_PACKET_RATE": {
        "threshold": 100,
        "severity": "HIGH"
    },

    "PORT_SCAN": {
        "threshold": 20,
        "severity": "HIGH"
    },

    "ICMP_FLOOD": {
        "threshold": 50,
        "severity": "MEDIUM"
    },

    "SYN_FLOOD": {
        "threshold": 50,
        "severity": "HIGH"
    }
}