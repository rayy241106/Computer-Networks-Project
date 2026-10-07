# Person 2 - Network Security and IDS

## Overview

This module implements the security and Intrusion Detection System (IDS)
component of the Computer Networks project.

It analyzes network packet information, detects suspicious traffic patterns,
generates security alerts, and calculates an overall network health score.

---

## Files

### analyzer.py

Main IDS engine.

It processes network packets and detects:

- High packet rate
- Port scanning
- ICMP flooding
- SYN flooding

### ids_rules.py

Contains IDS detection thresholds and severity levels.

Current rules:

| Rule | Threshold | Severity |
|------|-----------|----------|
| HIGH_PACKET_RATE | > 100 packets | HIGH |
| PORT_SCAN | > 20 ports | HIGH |
| ICMP_FLOOD | > 50 packets | MEDIUM |
| SYN_FLOOD | > 50 packets | HIGH |

### health_score.py

Calculates the network health score.

Starting score:

100

Score reductions:

- HIGH alert = -20
- MEDIUM alert = -10
- LOW alert = -5

Health status:

| Score | Status |
|-------|--------|
| 80-100 | HEALTHY |
| 60-79 | WARNING |
| 40-59 | POOR |
| 0-39 | CRITICAL |

### test_ids.py

Demonstrates the IDS using simulated network attacks.

The test includes:

1. Port scan
2. High packet-rate traffic
3. ICMP flood
4. SYN flood

### ids_output.json

Stores the final IDS analysis result.

Example structure:

```json
{
    "total_packets": 30,
    "alerts": [],
    "health_score": 100,
    "health_status": "HEALTHY"
}