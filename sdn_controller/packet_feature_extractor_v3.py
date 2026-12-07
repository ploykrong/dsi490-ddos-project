
import argparse
import csv
from collections import defaultdict
from statistics import mean, pstdev, pvariance

from scapy.all import PcapReader, IP, TCP, UDP

FLOW_TIMEOUT = 120.0
ACTIVE_IDLE_THRESHOLD = 5.0


def get_key(pkt):
    ip = pkt[IP]
    sport = dport = 0
    if TCP in pkt:
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
    return (ip.src, sport, ip.dst, dport, ip.proto)


def stats(values):
    if not values:
        return 0, 0, 0, 0
    return min(values), max(values), mean(values), pstdev(values)


def iat(times):
    return [(b - a) * 1e6 for a, b in zip(times, times[1:])]


def put_stats(row, prefix, values):
    mn, mx, avg, std = stats(values)
    row[f"{prefix} Min"] = mn
    row[f"{prefix} Max"] = mx
    row[f"{prefix} Mean"] = avg
    row[f"{prefix} Std"] = std


def new_flow(key):
    return {
        "key": key,
        "times": [],
        "lengths": [],
        "fwd_times": [],
        "bwd_times": [],
        "fwd_lengths": [],
        "bwd_lengths": [],
        "fwd_headers": [],
        "bwd_headers": [],
        "fwd_tcp_headers": [],
        "syn": 0,
        "rst": 0,
        "ack": 0,
        "urg": 0,
        "cwe": 0,
        "fwd_psh": 0,
        "init_fwd_window": -1,
        "init_bwd_window": -1,
        "fwd_data_packets": 0,
        "fwd_min_seg_size": [],
    }


def active_idle(times, threshold=ACTIVE_IDLE_THRESHOLD):
    if len(times) < 2:
        return [], []

    active = []
    idle = []
    start = previous = times[0]

    for timestamp in times[1:]:
        gap = timestamp - previous

        if gap > threshold:
            active.append((previous - start) * 1e6)
            idle.append(gap * 1e6)
            start = timestamp

        previous = timestamp

    if not idle:
        return [], []

    return active, idle


def calculate(f, force_inbound_zero=False):
    key = f["key"]
    times = f["times"]
    lengths = f["lengths"]
    fwd = f["fwd_lengths"]
    bwd = f["bwd_lengths"]

    duration_us = (times[-1] - times[0]) * 1e6 if len(times) > 1 else 0
    duration_s = duration_us / 1e6

    fi = iat(times)
    fwi = iat(f["fwd_times"])
    bwi = iat(f["bwd_times"])

    active, idle = active_idle(times)

    row = {
        "src_ip": key[0],
        "src_port": key[1],
        "dst_ip": key[2],
        "dst_port": key[3],
        "Protocol": key[4],
        "Flow Duration": duration_us,
        "Total Fwd Packets": len(fwd),
        "Total Backward Packets": len(bwd),
        "Total Length of Fwd Packets": sum(fwd),
        "Total Length of Bwd Packets": sum(bwd),
        "Flow Bytes/s": sum(lengths) / duration_s if duration_s > 0 else 0,
        "Flow Packets/s": len(lengths) / duration_s if duration_s > 0 else 0,
        "Fwd IAT Total": sum(fwi),
        "Bwd IAT Total": sum(bwi),
        "Fwd Packets/s": len(fwd) / duration_s if duration_s > 0 else 0,
        "Bwd Packets/s": len(bwd) / duration_s if duration_s > 0 else 0,
        "Fwd Header Length": max(0, sum(f["fwd_headers"])),
        "Bwd Header Length": max(0, sum(f["bwd_headers"])),
        "Fwd Header Length.1": max(0, sum(f["fwd_headers"])),
        "SYN Flag Count": int(f["syn"] > 0),
        "RST Flag Count": int(f["rst"] > 0),
        "ACK Flag Count": int(f["ack"] > 0),
        "URG Flag Count": int(f["urg"] > 0),
        "CWE Flag Count": int(f["cwe"] > 0),
        "Fwd PSH Flags": int(f["fwd_psh"] > 0),
        "Down/Up Ratio": len(bwd) / len(fwd) if fwd else 0,
        "Average Packet Size": mean(lengths) if lengths else 0,
        "Avg Fwd Segment Size": mean(fwd) if fwd else 0,
        "Avg Bwd Segment Size": mean(bwd) if bwd else 0,
        "Subflow Fwd Packets": len(fwd),
        "Subflow Fwd Bytes": sum(fwd),
        "Subflow Bwd Packets": len(bwd),
        "Subflow Bwd Bytes": sum(bwd),
        "Init_Win_bytes_forward": f["init_fwd_window"],
        "Init_Win_bytes_backward": f["init_bwd_window"],
        "act_data_pkt_fwd": f["fwd_data_packets"],
        "min_seg_size_forward": (
            min(f["fwd_min_seg_size"]) if f["fwd_min_seg_size"] else 0
        ),
    }

    put_stats(row, "Fwd Packet Length", fwd)
    put_stats(row, "Bwd Packet Length", bwd)
    put_stats(row, "Flow IAT", fi)
    put_stats(row, "Fwd IAT", fwi)
    put_stats(row, "Bwd IAT", bwi)
    put_stats(row, "Packet Length", lengths)

    row["Min Packet Length"] = min(lengths) if lengths else 0
    row["Max Packet Length"] = max(lengths) if lengths else 0  
    row["Packet Length Variance"] = pvariance(lengths) if lengths else 0

    for name, values in [("Active", active), ("Idle", idle)]:
        mn, mx, avg, std = stats(values)
        row[f"{name} Mean"] = avg
        row[f"{name} Std"] = std
        row[f"{name} Max"] = mx
        row[f"{name} Min"] = mn

    # Inbound based on the protected host in our SDN topology (or 0 if neutralized)
    if force_inbound_zero:
        row["Inbound"] = 0
    else:
        protected_host = "10.0.0.2"
        row["Inbound"] = int(
            key[2] == protected_host and key[0] != protected_host
        )

    return row


def extract(path, force_inbound_zero=False):
    flows = {}
    reverse_lookup = {}
    completed = []

    with PcapReader(path) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue

            key = get_key(pkt)
            timestamp = float(pkt.time)

            if key in flows:
                flow_key, direction = key, "fwd"
            elif key in reverse_lookup:
                flow_key, direction = reverse_lookup[key], "bwd"
            else:
                flow_key, direction = key, "fwd"

            if flow_key in flows:
                existing = flows[flow_key]
                if timestamp - existing["times"][-1] > FLOW_TIMEOUT:
                    completed.append(calculate(existing, force_inbound_zero))
                    del flows[flow_key]
                    reverse_lookup.pop(
                        (flow_key[2], flow_key[3],
                         flow_key[0], flow_key[1], flow_key[4]),
                        None
                    )

            if flow_key not in flows:
                flow_key, direction = key, "fwd"
                flows[key] = new_flow(key)
                reverse = (key[2], key[3], key[0], key[1], key[4])
                reverse_lookup[reverse] = key

            f = flows[flow_key]
            ip = pkt[IP]

            if TCP in pkt:
                length = len(bytes(pkt[TCP].payload))
            elif UDP in pkt:
                length = len(bytes(pkt[UDP].payload))
            else:
                length = len(bytes(ip.payload))
            ip_header = (ip.ihl or 5) * 4
            transport_header = 0

            if TCP in pkt:
                tcp = pkt[TCP]
                transport_header = (tcp.dataofs or 5) * 4
                flags = int(tcp.flags)

                f["syn"] += bool(flags & 0x02)
                f["rst"] += bool(flags & 0x04)
                f["ack"] += bool(flags & 0x10)
                f["urg"] += bool(flags & 0x20)
                f["cwe"] += bool(flags & 0x80)

                if direction == "fwd":
                    f["fwd_psh"] += bool(flags & 0x08)
                    f["fwd_tcp_headers"].append(transport_header)
                    f["fwd_min_seg_size"].append(transport_header)

                    if len(bytes(tcp.payload)) > 0:
                        f["fwd_data_packets"] += 1

                    if f["init_fwd_window"] == -1:
                        f["init_fwd_window"] = tcp.window
                else:
                    if f["init_bwd_window"] == -1:
                        f["init_bwd_window"] = tcp.window

            elif UDP in pkt:
                transport_header = 8

            f["times"].append(timestamp)
            f["lengths"].append(length)
            f[f"{direction}_times"].append(timestamp)
            f[f"{direction}_lengths"].append(length)
            f[f"{direction}_headers"].append(
                transport_header
            )

    completed.extend(calculate(f, force_inbound_zero) for f in flows.values())
    return completed


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("--output", default="flow_features_v3.csv")
    parser.add_argument("--inbound-zero", action="store_true", help="Set Inbound=0 to mitigate Inbound feature bias on SDN testbed")
    args = parser.parse_args()

    rows = extract(args.pcap, force_inbound_zero=args.inbound_zero)

    if rows:
        with open(args.output, "w", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)

    print("Total flows:", len(rows))
    print("Output:", args.output)

    if rows:
        print("Calculated columns:", len(rows[0]))
        print("TCP Initial Window (Fwd):",
              rows[0]["Init_Win_bytes_forward"])
        print("TCP Initial Window (Bwd):",
              rows[0]["Init_Win_bytes_backward"])
        print("Active Mean:", rows[0]["Active Mean"])
        print("Idle Mean:", rows[0]["Idle Mean"])
