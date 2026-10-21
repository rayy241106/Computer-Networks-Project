
"""
Network health scoring for the six-rule IDS.

This is a project-defined indicator, not a standard security metric.
An IDS alert indicates a suspicious pattern, not a confirmed attack.
"""

from collections import Counter


# Initial project-defined weights.
# These can be calibrated after testing real Cisco scenarios.
RULE_WEIGHTS = {
    "ICMP_NETWORK_SWEEP": 15,
    "REPEATED_ICMP_REQUESTS": 15,
    "ARP_DISCOVERY_BURST": 10,
    "MULTIPLE_SERVICE_PROBING": 15,
    "ICMP_ABOVE_BASELINE": 15,
    "UNREACHABLE_DESTINATION_RESPONSES": 10,
}


def calculate_health_score(alerts):
    """
    Calculate a score from 0 to 100.

    Each distinct rule contributes its configured penalty once.
    Repeated alerts from the same rule do not repeatedly deduct
    points, preventing one noisy rule from dominating the score.

    Args:
        alerts: List of IDS alert dictionaries.

    Returns:
        Dictionary containing score, status, and alert summary.
    """
    if alerts is None:
        alerts = []

    if not isinstance(alerts, list):
        raise TypeError("alerts must be a list")

    rule_counts = Counter()
    unknown_rules = []

    for alert in alerts:
        if not isinstance(alert, dict):
            raise TypeError("Each alert must be a dictionary")

        rule_id = alert.get("rule_id")

        if rule_id in RULE_WEIGHTS:
            rule_counts[rule_id] += 1
        else:
            unknown_rules.append(str(rule_id or "UNKNOWN"))

    penalty = sum(
        RULE_WEIGHTS[rule_id]
        for rule_id in rule_counts
    )

    score = max(0, 100 - penalty)

    if score >= 90:
        status = "HEALTHY"
    elif score >= 70:
        status = "CAUTION"
    elif score >= 40:
        status = "WARNING"
    else:
        status = "CRITICAL"

    return {
        "health_score": score,
        "status": status,
        "alerts_count": len(alerts),
        "distinct_rules_triggered": len(rule_counts),
        "rule_counts": dict(rule_counts),
        "penalty_applied": penalty,
        "unknown_rule_ids": unknown_rules,
        "scoring_method": (
            "100 minus one configured penalty per distinct "
            "recognized rule, with a minimum score of 0"
        ),
    }
