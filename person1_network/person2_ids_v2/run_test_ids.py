
import sys
from collections import Counter
from pathlib import Path

from traffic_converter import load_csv_records
from netsim_analyzer import analyze_records, save_analysis_json


def main():
    if len(sys.argv) > 1:
        trace_file = Path(sys.argv[1])
    else:
        trace_file = Path("Packet Trace_icmp_test.csv")

    if not trace_file.is_file():
        print(f"ERROR: File not found: {trace_file.resolve()}")
        print('Usage: python3 run_ids_test.py "trace_file.csv"')
        sys.exit(1)

    print("=" * 55)
    print("NETSIM INTRUSION DETECTION SYSTEM")
    print("=" * 55)
    print("Input file:", trace_file.resolve())

    try:
        records = load_csv_records(str(trace_file))
        results = analyze_records(records)
    except Exception as exc:
        print("ERROR:", exc)
        sys.exit(1)

    protocol_counts = Counter(
        record.get("protocol", "UNKNOWN")
        for record in records
    )

    print("Loaded records:", len(records))
    print("Protocol counts:", dict(protocol_counts))
    print("Windows analyzed:", results.get("window_count", 0))
    print("Total records analyzed:", results.get("total_records", 0))

    alerts = results.get("alerts", [])
    print("Total alerts:", len(alerts))

    for index, alert in enumerate(alerts, start=1):
        print(f"Alert {index}: {alert}")

    if not alerts:
        print("No alerts generated for this trace.")

    output_file = trace_file.with_name(
        f"{trace_file.stem}_ids_results.json"
    )

    try:
        save_analysis_json(results, str(output_file))
        print("Results saved to:", output_file.resolve())
    except Exception as exc:
        print("ERROR saving results:", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
