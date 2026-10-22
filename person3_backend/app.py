import sqlite3
from pathlib import Path

from flask import Flask, jsonify

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "network_security.db"


def get_connection():
    """Connect to the existing project database."""
    if not DB_PATH.is_file():
        raise FileNotFoundError(
            f"Database not found: {DB_PATH}"
        )

    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def fetch_all(query, parameters=()):
    """Execute a SELECT query and return dictionaries."""
    conn = get_connection()

    try:
        cursor = conn.execute(query, parameters)
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def fetch_one(query, parameters=()):
    """Execute a SELECT query and return one dictionary."""
    conn = get_connection()

    try:
        cursor = conn.execute(query, parameters)
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project": "Computer Networks Security Monitoring",
        "status": "running",
        "endpoints": [
            "/api/alerts",
            "/api/stats",
            "/api/security",
            "/api/health-score",
            "/api/traffic",
        ],
    })


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    """Return recent security alerts."""
    try:
        alerts = fetch_all("""
            SELECT
                id,
                timestamp,
                alert_type,
                severity,
                description,
                source_ip,
                destination_ip
            FROM security_alerts
            ORDER BY id DESC
        """)

        return jsonify(alerts)

    except Exception as exc:
        app.logger.exception("Could not retrieve alerts")
        return jsonify({
            "error": "Could not retrieve security alerts",
            "details": str(exc),
        }), 500


@app.route("/api/stats", methods=["GET"])
def get_stats():
    """Return alert totals and the latest traffic metrics."""
    try:
        alert_stats = fetch_one("""
            SELECT
                COUNT(*) AS total_alerts,
                SUM(CASE
                    WHEN UPPER(severity) = 'CRITICAL'
                    THEN 1 ELSE 0
                END) AS critical_alerts,
                SUM(CASE
                    WHEN UPPER(severity) = 'HIGH'
                    THEN 1 ELSE 0
                END) AS high_alerts,
                SUM(CASE
                    WHEN UPPER(severity) = 'MEDIUM'
                    THEN 1 ELSE 0
                END) AS medium_alerts,
                SUM(CASE
                    WHEN UPPER(severity) = 'LOW'
                    THEN 1 ELSE 0
                END) AS low_alerts
            FROM security_alerts
        """)

        latest_traffic = fetch_one("""
            SELECT *
            FROM traffic_metrics
            ORDER BY id DESC
            LIMIT 1
        """)

        traffic_count = fetch_one("""
            SELECT COUNT(*) AS total
            FROM traffic_metrics
        """)

        return jsonify({
            "total_alerts": alert_stats["total_alerts"] or 0,
            "critical_alerts": alert_stats["critical_alerts"] or 0,
            "high_alerts": alert_stats["high_alerts"] or 0,
            "medium_alerts": alert_stats["medium_alerts"] or 0,
            "low_alerts": alert_stats["low_alerts"] or 0,
            "latest_traffic": latest_traffic,
            "traffic_records": traffic_count["total"] or 0,
        })

    except Exception as exc:
        app.logger.exception("Could not retrieve statistics")
        return jsonify({
            "error": "Could not retrieve statistics",
            "details": str(exc),
        }), 500


@app.route("/api/security", methods=["GET"])
def get_security():
    """Return database and monitoring status."""
    try:
        alert_count = fetch_one("""
            SELECT COUNT(*) AS total
            FROM security_alerts
        """)

        scenarios = fetch_all("""
            SELECT DISTINCT scenario
            FROM traffic_metrics
            WHERE scenario IS NOT NULL
            ORDER BY scenario
        """)

        return jsonify({
            "status": "active",
            "database": "connected",
            "alert_count": alert_count["total"] or 0,
            "traffic_scenarios": [
                row["scenario"] for row in scenarios
            ],
        })

    except Exception as exc:
        app.logger.exception("Security status check failed")
        return jsonify({
            "status": "error",
            "database": "disconnected",
            "details": str(exc),
        }), 500


@app.route("/api/health-score", methods=["GET"])
def get_health_score():
    """Return recorded network health scores."""
    try:
        scores = fetch_all("""
            SELECT *
            FROM health_scores
            ORDER BY id DESC
        """)

        return jsonify(scores)

    except Exception as exc:
        app.logger.exception("Could not retrieve health scores")
        return jsonify({
            "error": "Could not retrieve health scores",
            "details": str(exc),
        }), 500


@app.route("/api/traffic", methods=["GET"])
def get_traffic():
    """Return imported normal, mixed, and heavy traffic scenarios."""
    try:
        traffic = fetch_all("""
            SELECT *
            FROM traffic_metrics
            ORDER BY id DESC
        """)

        return jsonify(traffic)

    except Exception as exc:
        app.logger.exception("Could not retrieve traffic metrics")
        return jsonify({
            "error": "Could not retrieve traffic metrics",
            "details": str(exc),
        }), 500


@app.errorhandler(404)
def not_found(_error):
    return jsonify({
        "error": "Endpoint not found",
        "available_endpoints": [
            "/",
            "/api/alerts",
            "/api/stats",
            "/api/security",
            "/api/health-score",
            "/api/traffic",
        ],
    }), 404


if __name__ == "__main__":
    print("=" * 55)
    print("COMPUTER NETWORKS SECURITY MONITORING API")
    print("=" * 55)
    print(f"Database: {DB_PATH}")
    print("Server: http://127.0.0.1:5000")
    print("=" * 55)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )