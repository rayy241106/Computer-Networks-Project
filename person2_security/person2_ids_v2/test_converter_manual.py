
from pathlib import Path
from traffic_converter import load_csv_records

# Change this filename to the actual CSV packet trace you have.
trace_file = Path("Packet Trace_icmp_test.csv")

if not trace_file.exists():
    print(f"File not found: {trace_file.resolve()}")
    print("Update trace_file to the correct path.")
else:
    records = load_csv_records(trace_file)

    print("Total normalized records:", len(records))

    if records:
        print("\nFirst 5 normalized records:")
        for record in records[:5]:
            print(record)

        print("\nProtocol counts:")
        counts = {}
        for record in records:
            protocol = record["protocol"]
            counts[protocol] = counts.get(protocol, 0) + 1

        for protocol, count in sorted(counts.items()):
            print(f"{protocol}: {count}")
    else:
        print("No records were converted. Check the timestamp column.")

