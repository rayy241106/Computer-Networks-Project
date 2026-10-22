import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

# Project paths
PROJECT_DIR = Path(__file__).resolve().parent.parent
IDS_DIR = PROJECT_DIR / "person2_security" / "person2_ids_v2"
DB_PATH = Path(__file__).resolve().parent / "network_security.db"
OUTPUT_DIR = IDS_DIR / "output"

PACKET_FILES = [
    IDS_DIR / "Packet Trace_icmp_test.csv",
    IDS_DIR / "pt_tcp_test.csv",
]

# Make local IDS modules importable.
if str(IDS_DIR) not in sys.path:
    sys.path.insert(0, str(IDS_DIR))

from traffic_converter import load_csv_records
from netsim_analyzer import analyze_records, save_analysis_json


def get_connection():
    if not DB_PATH.exists():
        raise FileNotFoundError(f"Database not found: {DB_PATH}")

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def get_field(alert, *names, default=""):
    if not isinstance(alert, dict):
        return default

    for name in names:
        value = alert.get(name)
        if value is not None and str(value).strip():
            return str(value).strip()

    return default


def get_alert_list(result):
    """Support the analyzer's usual dictionary result structure."""
    if isinstance(result, list):
        return result

    if isinstance(result, dict):
        for key in ("alerts", "detections", "security_alerts"):
            value = result.get(key)
            if isinstance(value, list):
                return value

        return []

    return []


def prepare_database(connection):
    columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(security_alerts)"
        ).fetchall()
    }

    required = {
        "alert_type",
        "source_ip",
        "destination_ip",
        "description",
    }

    missing = required - columns
    if missing:
        raise RuntimeError(
            "Missing security_alerts columns: "
            + ", ".join(sorted(missing))
        )


def insert_alert_once(connection, alert_type, source_ip,
                      destination_ip, description):
    """
    Insert only if an identical alert does not already exist.
    Does not delete or modify existing alerts.
    """
    existing = connection.execute(
        """
        SELECT 1
        FROM security_alerts
        WHERE COALESCE(alert_type, '') = ?
          AND COALESCE(source_ip, '') = ?
          AND COALESCE(destination_ip, '') = ?
          AND COALESCE(description, '') = ?
        LIMIT 1
        """,
        (alert_type, source_ip, destination_ip, description),
    ).fetchone()

    if existing:
        return False

    columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(security_alerts)"
        ).fetchall()
    }

    values = {
        "alert_type": alert_type,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "description": description,
    }

    now = datetime.now(timezone.utc).isoformat()

    if "severity" in columns:
        values["severity"] = "MEDIUM"

    if "status" in columns:
        values["status"] = "OPEN"

    if "timestamp" in columns:
        values["timestamp"] = now
    elif "created_at" in columns:
        values["created_at"] = now

    selected = [key for key in values if key in columns]
    column_sql = ", ".join(f'"{key}"' for key in selected)
    placeholders = ", ".join("?" for _ in selected)

    connection.execute(
        f"INSERT INTO security_alerts ({column_sql}) "
        f"VALUES ({placeholders})",
        [values[key] for key in selected],
    )

    return True


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    try:
        connection = get_connection()
        prepare_database(connection)
    except Exception as exc:
        print(f"ERROR opening database: {exc}")
        sys.exit(1)

    inserted = 0
    skipped = 0

    try:
        for packet_file in PACKET_FILES:
            if not packet_file.exists():
                print(f"SKIPPED missing file: {packet_file.name}")
                continue

            print(f"\nAnalyzing {packet_file.name}...")

            records = load_csv_records(packet_file)
            result = analyze_records(records)
            alerts = get_alert_list(result)

            print(f"Records loaded: {len(records)}")
            print(f"Alerts detected: {len(alerts)}")

            # Save the analyzer output using its existing output function.
            output_file = OUTPUT_DIR / (
                packet_file.stem.replace(" ", "_") + "_analysis.json"
            )
            save_analysis_json(result, output_file)

            for alert in alerts:
                alert_type = get_field(
                    alert,
                    "rule_id",
                    "classification",
                    "alert_type",
                    "type",
                    "rule",
                    default="IDS_ALERT",
                )

                source_ip = get_field(
                    alert,
                    "source_ip",
                    "src_ip",
                    "source",
                    default="Unknown",
                )

                destination_ip = get_field(
                    alert,
                    "destination_ip",
                    "dst_ip",
                    "destination",
                    default="Unknown",
                )

                reason = get_field(
                    alert,
                    "description",
                    "message",
                    "reason",
                    "details",
                    default="IDS rule detected suspicious network activity.",
                )

                observed = get_field(
                    alert, "observed", "observed_value", "count"
                )
                threshold = get_field(
                    alert, "threshold", "threshold_value"
                )

                description_parts = [
                    reason,
                    f"Source file: {packet_file.name}",
                ]

                if observed:
                    description_parts.append(f"Observed: {observed}")

                if threshold:
                    description_parts.append(f"Threshold: {threshold}")

                description = " | ".join(description_parts)

                if insert_alert_once(
                    connection,
                    alert_type,
                    source_ip,
                    destination_ip,
                    description,
                ):
                    inserted += 1
                else:
                    skipped += 1

        connection.commit()

    except Exception as exc:
        connection.rollback()
        print(f"\nERROR during IDS import: {exc}")
        sys.exit(1)

    finally:
        connection.close()

    print("\n========================================")
    print("IDS IMPORT SUMMARY")
    print(f"New alerts inserted: {inserted}")
    print(f"Duplicate alerts skipped: {skipped}")
    print(f"Database: {DB_PATH}")
    print("========================================")


if __name__ == "__main__":
    main()