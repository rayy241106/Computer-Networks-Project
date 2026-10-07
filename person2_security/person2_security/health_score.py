def calculate_health_score(alerts, total_packets=0):

    score = 100


    # -----------------------------------------
    # Traffic volume impact
    # -----------------------------------------

    if total_packets > 200000:

        score -= 40

    elif total_packets > 100000:

        score -= 20


    # -----------------------------------------
    # Security alert impact
    # -----------------------------------------

    for alert in alerts:

        if alert["severity"] == "HIGH":

            score -= 20

        elif alert["severity"] == "MEDIUM":

            score -= 10

        elif alert["severity"] == "LOW":

            score -= 5


    # Prevent score from going below zero

    if score < 0:

        score = 0


    return score


def health_status(score):

    if score >= 80:

        return "HEALTHY"

    elif score >= 60:

        return "WARNING"

    elif score >= 40:

        return "POOR"

    else:

        return "CRITICAL"