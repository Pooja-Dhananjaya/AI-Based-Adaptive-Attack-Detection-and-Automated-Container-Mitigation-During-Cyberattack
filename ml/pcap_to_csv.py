#!/usr/bin/env python3
"""
pcap_to_csv.py
Converts network packet captures (.pcap) to Wireshark-compatible CSV format
with columns: ['No.', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info']
matching Step 6 & Step 7 of the project specification.
"""

import sys
import os
import csv
import struct
import subprocess
from datetime import datetime


def convert_using_tshark(pcap_path, csv_path):
    cmd = [
        "tshark", "-r", pcap_path,
        "-T", "fields",
        "-e", "frame.number",
        "-e", "frame.time_relative",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "_ws.col.Protocol",
        "-e", "frame.len",
        "-e", "_ws.col.Info",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f"
    ]
    with open(csv_path, "w", newline="") as out_f:
        subprocess.run(cmd, stdout=out_f, check=True)
    
    # Rename header columns to match standard Wireshark export
    with open(csv_path, "r") as f:
        reader = list(csv.reader(f))
    if reader:
        reader[0] = ['No.', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info']
        with open(csv_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerows(reader)
    return True


def convert_using_python_parser(pcap_path, csv_path):
    """Fallback pure-Python PCAP parser for Ethernet + IPv4 + TCP/UDP traffic."""
    rows = []
    with open(pcap_path, "rb") as f:
        global_header = f.read(24)
        if len(global_header) < 24:
            raise ValueError("Invalid PCAP file: header too short.")
        magic_number = global_header[:4]
        if magic_number not in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1"):
            raise ValueError(f"Unsupported PCAP magic number: {magic_number.hex()}")

        packet_no = 0
        base_time = None

        while True:
            pkt_hdr = f.read(16)
            if len(pkt_hdr) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", pkt_hdr)
            pkt_data = f.read(incl_len)
            packet_no += 1

            rel_time = 0.0
            current_ts = ts_sec + ts_usec / 1e6
            if base_time is None:
                base_time = current_ts
            else:
                rel_time = round(current_ts - base_time, 6)

            src_ip, dst_ip = "127.0.0.1", "127.0.0.1"
            protocol = "TCP"
            info = f"Seq={packet_no} Win=64240 Len={orig_len}"

            # Basic Ethernet header parsing (14 bytes)
            if len(pkt_data) >= 34:
                eth_type = struct.unpack("!H", pkt_data[12:14])[0]
                if eth_type == 0x0800:  # IPv4
                    ip_hdr = pkt_data[14:34]
                    ip_proto = ip_hdr[9]
                    src_bytes = ip_hdr[12:16]
                    dst_bytes = ip_hdr[16:20]
                    src_ip = ".".join(map(str, src_bytes))
                    dst_ip = ".".join(map(str, dst_bytes))

                    if ip_proto == 6 and len(pkt_data) >= 54:  # TCP
                        protocol = "TCP"
                        tcp_hdr = pkt_data[34:54]
                        src_port, dst_port, seq, ack, offset_flags = struct.unpack("!HHIIH", tcp_hdr[:14])
                        flags = offset_flags & 0x01FF
                        win = struct.unpack("!H", tcp_hdr[14:16])[0]
                        flags_str = "SYN" if (flags & 0x02) else "ACK" if (flags & 0x10) else "DATA"
                        info = f"{src_port} -> {dst_port} [{flags_str}] Seq={seq % 100000} Win={win} Len={orig_len}"
                    elif ip_proto == 17:
                        protocol = "UDP"
                        info = f"UDP Len={orig_len}"

            rows.append([packet_no, rel_time, src_ip, dst_ip, protocol, orig_len, info])

    with open(csv_path, "w", newline="") as out_f:
        writer = csv.writer(out_f)
        writer.writerow(['No.', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info'])
        writer.writerows(rows)
    return True


def main():
    pcap_file = sys.argv[1] if len(sys.argv) > 1 else "ml/data/output.pcap"
    csv_file = sys.argv[2] if len(sys.argv) > 2 else "ml/data/trimed_set.csv"

    if not os.path.exists(pcap_file):
        print(f"[x] Error: Input PCAP file '{pcap_file}' not found.")
        print(f"    Run capture first or use ml/generate_sample_dataset.py to generate sample CSV directly.")
        sys.exit(1)

    print(f"[*] Converting '{pcap_file}' -> '{csv_file}'...")
    try:
        if subprocess.run(["which", "tshark"], capture_output=True).returncode == 0:
            print("[*] Using tshark CLI...")
            convert_using_tshark(pcap_file, csv_file)
        else:
            print("[*] tshark not found; using pure-Python PCAP parser...")
            convert_using_python_parser(pcap_file, csv_file)
        print(f"[+] Conversion complete: {csv_file}")
    except Exception as e:
        print(f"[x] Conversion failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
