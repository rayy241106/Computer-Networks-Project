import csv


def load_netsim_file(filename):
    """
    Load a NetSim Link Metrics CSV file.

    The function searches for the row whose Link ID is 'All'
    instead of assuming it is always at a fixed row number.
    """

    with open(filename, "r", newline="") as file:

        rows = list(csv.reader(file))


    # Find the overall network row
    all_row = None

    for row in rows:

        if row and row[0].strip() == "All":

            all_row = row
            break


    # Make sure the All row was found
    if all_row is None:

        raise ValueError(
            "Could not find the 'All' row in the NetSim CSV file."
        )


    # Make sure enough columns exist
    if len(all_row) < 11:

        raise ValueError(
            "The NetSim CSV does not contain the expected columns."
        )


    data = {
        "total_data_packets": int(all_row[2]),
        "total_control_packets": int(all_row[3]),
        "data_packets_errored": int(all_row[4]),
        "control_packets_errored": int(all_row[5]),
        "data_packets_collided": int(all_row[6]),
        "control_packets_collided": int(all_row[7]),
        "bytes_transmitted": int(all_row[8]),
        "payload_transmitted": int(all_row[9]),
        "overhead_transmitted": int(all_row[10])
    }

    return data


def calculate_error_rate(data):
    """
    Calculate the percentage of transmitted data packets
    that resulted in errors.
    """

    packets = data["total_data_packets"]

    if packets == 0:
        return 0

    return (
        data["data_packets_errored"] / packets
    ) * 100


def calculate_overhead_ratio(data):
    """
    Calculate the percentage of transmitted bytes
    that are network overhead.
    """

    total_bytes = data["bytes_transmitted"]

    if total_bytes == 0:
        return 0

    return (
        data["overhead_transmitted"] / total_bytes
    ) * 100