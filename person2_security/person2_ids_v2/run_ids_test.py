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
        sys.exit(1)

    print("Input file:", trace_file.resolve())

    records = load_csv_records(str(trace_file))
    results = analyze_records(records)

    print("Loaded records:", len(records))
    print("Protocol counts:", dict(Counter(
        record.get("protocol", "UNKNOWN") for record in records
    )))
    print("Windows analyzed:", results.get("window_count", 0))
    print("Total records analyzed:", results.get("total_records", 0))
    print("Total alerts:", len(results.get("alerts", [])))

    for alert in results.get("alerts", []):
        print("ALERT:", alert)

    output_file = trace_file.with_name(
        f"{trace_file.stem}_ids_results.json"
    )
    save_analysis_json(results, str(output_file))
    print("Results saved to:", output_file.resolve())


if __name__ == "__main__":
    main()
