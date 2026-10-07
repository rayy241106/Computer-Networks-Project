from flask import Flask, jsonify, request
from flask_cors import CORS
from database import get_db_connection, init_db

app = Flask(__name__)
CORS(app)

# Create database/tables if they don't already exist
init_db()


@app.route("/")
def home():
    return jsonify({
        "message": "Computer Networks Project Backend is running"
    })


@app.route("/health")
def health():
    return jsonify({
        "status": "healthy"
    })


@app.route("/api/traffic", methods=["GET"])
def get_traffic():
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM traffic_metrics ORDER BY id DESC"
    ).fetchall()
    conn.close()

    return jsonify([dict(row) for row in rows])




@app.route("/api/health-score", methods=["GET"])
def get_health_score():
    conn = get_db_connection()
    row = conn.execute(
        "SELECT * FROM health_scores ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()

    if row is None:
        return jsonify({
            "message": "No health score available yet"
        }), 404

    return jsonify(dict(row))


@app.route("/api/traffic", methods=["POST"])
def add_traffic():
    data = request.get_json()

    conn = get_db_connection()

    conn.execute("""
        INSERT INTO traffic_metrics (
            timestamp,
            data_packets,
            control_packets,
            data_packets_errored,
            data_packets_collided,
            bytes_transmitted,
            bytes_received
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        data["timestamp"],
        data.get("data_packets", 0),
        data.get("control_packets", 0),
        data.get("data_packets_errored", 0),
        data.get("data_packets_collided", 0),
        data.get("bytes_transmitted", 0),
        data.get("bytes_received", 0)
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "Traffic data added successfully"
    }), 201

@app.route("/api/alerts", methods=["POST"])
def add_alert():
    data = request.get_json()

    conn = get_db_connection()

    conn.execute("""
        INSERT INTO security_alerts (
            timestamp,
            alert_type,
            severity,
            description,
            source_ip,
            destination_ip
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        data["timestamp"],
        data["alert_type"],
        data["severity"],
        data.get("description"),
        data.get("source_ip"),
        data.get("destination_ip")
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "Alert added successfully"
    }), 201


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    conn = get_db_connection()

    rows = conn.execute("""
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
    """).fetchall()

    conn.close()

    return jsonify([dict(row) for row in rows])

@app.route("/api/health-score", methods=["POST"])
def add_health_score():
    data = request.get_json()

    conn = get_db_connection()

    conn.execute("""
        INSERT INTO health_scores (
            timestamp,
            score,
            status
        )
        VALUES (?, ?, ?)
    """, (
        data["timestamp"],
        data["score"],
        data["status"]
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "Health score added successfully"
    }), 201

if __name__ == "__main__":
    app.run(debug=True)

