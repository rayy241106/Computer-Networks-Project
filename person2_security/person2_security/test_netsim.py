import json

from netsim_analyzer import NetSimSecurityAnalyzer
from health_score import calculate_health_score, health_status


# Create analyzer
analyzer = NetSimSecurityAnalyzer()


# NetSim files
files = [
    "data/normal_trafic_results.csv",
    "data/mixed_trafic_results.csv",
    "data/heavy_trafic_results.csv"
]


# Store all results
all_results = {}


# Analyze each traffic scenario
for filename in files:

    print()
    print("========================================")
    print("Analyzing:", filename)
    print("========================================")

    result = analyzer.analyze(filename)

    total_packets = result["metrics"]["total_data_packets"]

    # Calculate health score
    score = calculate_health_score(
        result["alerts"],
        total_packets
    )

    status = health_status(score)

    # Create scenario name
    if "normal" in filename.lower():
        scenario = "normal"

    elif "mixed" in filename.lower():
        scenario = "mixed"

    elif "heavy" in filename.lower():
        scenario = "heavy"

    else:
        scenario = filename

    # Add health information
    result["health_score"] = score
    result["health_status"] = status

    # Store result
    all_results[scenario] = result

    print()
    print("Health Score:", score)
    print("Health Status:", status)


# Save all results to JSON
output_file = "person2_security/ids_output.json"

with open(output_file, "w") as file:

    json.dump(
        all_results,
        file,
        indent=4
    )


print()
print("========================================")
print("Analysis Complete")
print("========================================")

print()
print("Results saved to:")
print(output_file)
