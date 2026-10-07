from traffic_converter import (
    load_netsim_file,
    calculate_error_rate,
    calculate_overhead_ratio
)


class NetSimSecurityAnalyzer:

    def analyze(self, filename):

        data = load_netsim_file(filename)

        error_rate = calculate_error_rate(data)

        overhead_ratio = calculate_overhead_ratio(data)

        alerts = []


        # -----------------------------------------
        # Rule 1: High packet error rate
        # -----------------------------------------

        if error_rate > 0.10:

            alerts.append({
                "type": "HIGH_PACKET_ERROR_RATE",
                "severity": "HIGH",
                "message": "High percentage of packets resulted in errors"
            })

        elif error_rate > 0.05:

            alerts.append({
                "type": "ELEVATED_PACKET_ERROR_RATE",
                "severity": "MEDIUM",
                "message": "Elevated packet error rate detected"
            })


        # -----------------------------------------
        # Rule 2: High traffic volume
        # -----------------------------------------

        if data["total_data_packets"] > 200000:

            alerts.append({
                "type": "HIGH_TRAFFIC_VOLUME",
                "severity": "HIGH",
                "message": "Very high network traffic volume detected"
            })

        elif data["total_data_packets"] > 100000:

            alerts.append({
                "type": "ELEVATED_TRAFFIC_VOLUME",
                "severity": "MEDIUM",
                "message": "Elevated network traffic volume detected"
            })


        # -----------------------------------------
        # Rule 3: High network overhead
        # -----------------------------------------

        if overhead_ratio > 10:

            alerts.append({
                "type": "HIGH_NETWORK_OVERHEAD",
                "severity": "MEDIUM",
                "message": "High network overhead detected"
            })


        return {
            "metrics": data,
            "error_rate": round(error_rate, 4),
            "overhead_ratio": round(overhead_ratio, 4),
            "alerts": alerts
        }