import csv
import os
import sys
from datetime import datetime, timezone

# Allow imports from the project root and backend directory.
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import get_db_connection, init_db

DATA_DIR = os.path.join(PROJECT_DIR, "data")

FILES = {
    "normal": "normal_trafic_results.csv",
    "mixed": "mixed_trafic_results.csv",
    "heavy": "heavy_trafic_results.csv",
}


def read_traffic_summary(filename):
    path = os.path.join(DATA_DIR, filename)

    with open(path, newline="", encoding="utf-8-sig") as file:
        rows = csv.reader(file)

        for row in rows:
            if row and row[0].strip() == "All":
                # Based on the CSV summary rows you provided.
                return {
                    "data_packets": int(row[2]),
                    "control_packets": int(row[3]),
                    "data_packets_errored": int(row[4]),
                    "data_packets_collided": int(row[5]),
                    "bytes_transmitted": int(row[8]),
                    "bytes_received": int(row[9]),
                }

    raise ValueError(f"No 'All' summary row found in {filename}")


def import_traffic():
    init_db()
    conn = get_db_connection()

    try:
        # Add a scenario column without deleting existing records.
        columns = conn.execute(
            "PRAGMA table_info(traffic_metrics)"
        ).fetchall()

        if "scenario" not in [column["name"] for column in columns]:
            conn.execute(
                "ALTER TABLE traffic_metrics ADD COLUMN scenario TEXT"
            )

        for scenario, filename in FILES.items():
            metrics = read_traffic_summary(filename)

            # Make rerunning this script safe.
            conn.execute(
                "DELETE FROM traffic_metrics WHERE scenario = ?",
                (scenario,),
            )

            conn.execute(
                """
                INSERT INTO traffic_metrics (
                    timestamp,
                    data_packets,
                    control_packets,
                    data_packets_errored,
                    data_packets_collided,
                    bytes_transmitted,
                    bytes_received,
                    scenario
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.now(timezone.utc).isoformat(),
                    metrics["data_packets"],
                    metrics["control_packets"],
                    metrics["data_packets_errored"],
                    metrics["data_packets_collided"],
                    metrics["bytes_transmitted"],
                    metrics["bytes_received"],
                    scenario,
                ),
            )

            print(f"Imported {scenario}: {metrics}")

        conn.commit()
        print("\nTraffic data imported successfully.")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


if __name__ == "__main__":
    import_traffic()