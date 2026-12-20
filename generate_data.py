"""Generate a reproducible synthetic network-traffic dataset for the academic IDS demo."""
from pathlib import Path
import random
import pandas as pd

RANDOM_STATE = 42
random.seed(RANDOM_STATE)

def make_row(label):
    if label == "Normal":
        packet_count = random.randint(5, 80)
        failed_connections = random.randint(0, 3)
        avg_packet_size = random.randint(250, 1250)
        duration = round(random.uniform(2, 180), 2)
        unique_ports = random.randint(1, 5)
        bytes_sent = random.randint(500, 50000)
    else:
        # Synthetic patterns representing unusually intense or suspicious traffic.
        packet_count = random.randint(90, 500)
        failed_connections = random.randint(4, 60)
        avg_packet_size = random.randint(40, 1450)
        duration = round(random.uniform(0.2, 45), 2)
        unique_ports = random.randint(6, 40)
        bytes_sent = random.randint(10000, 250000)
    return [packet_count, failed_connections, avg_packet_size, duration,
            unique_ports, bytes_sent, label]

def main():
    rows = []
    for _ in range(700):
        rows.append(make_row("Normal"))
        rows.append(make_row("Attack"))
    random.shuffle(rows)
    columns = ["packet_count", "failed_connections", "avg_packet_size",
               "duration_seconds", "unique_ports", "bytes_sent", "label"]
    out = Path(__file__).with_name("network_traffic.csv")
    pd.DataFrame(rows, columns=columns).to_csv(out, index=False)
    print(f"Dataset created: {out.name} ({len(rows)} records)")

if __name__ == "__main__":
    main()
