
"""
Central configuration for the time-window IDS.
Thresholds are experimental starting values, not universal standards.
"""

WINDOW_SECONDS = 10

# Initial thresholds must be calibrated against normal simulations.
TRAFFIC_BURST_MULTIPLIER = 3.0

# A port-scan candidate requires many distinct destination ports
# from the same source within one time window.
PORT_SCAN_MIN_DISTINCT_PORTS = 20

# Placeholders only: enable these rules after confirming the
# CSV provides the required protocol/flag/connection fields.
SYN_FLOOD_ENABLED = False
ICMP_FLOOD_ENABLED = False

# Avoid decisions based on tiny samples.
MIN_PACKETS_FOR_ERROR_RATE = 100

# Initial comparison settings; tune with actual simulation data.
ERROR_RATE_MULTIPLIER = 3.0
