#!/usr/bin/env python3
"""
scripts/metrics_exporter.py — Project B37
Telemetry Exporter for Prometheus & Grafana Integration
Serves cluster status, attack alerts, container locations, and migration events.
"""

import os
import sys
import time
import json
import socket
import datetime
import subprocess
from http.server import HTTPServer, BaseHTTPRequestHandler

PORT = int(os.getenv("EXPORTER_PORT", "9105"))
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE_FILE = os.path.join(BASE_DIR, "migration_data", "migration_history", "migration_state.json")
DETECTION_LOG = os.path.join(BASE_DIR, "logs", "detection.log")


def get_cluster_state():
    state = {
        "nodes": {"master": 1, "vgst-04": 1, "nmit-03-b650m-k": 1},
        "workloads": {
            "web-app": {"node": "vgst-04", "healthy": 1},
            "background-worker": {"node": "vgst-04", "healthy": 1},
            "data-processor": {"node": "vgst-04", "healthy": 1},
            "monitoring-app": {"node": "vgst-04", "healthy": 1},
            "bucketlist-node-c": {"node": "vgst-04", "healthy": 1}
        },
        "attack_detected": 0,
        "attack_type": "TCP_SYN_FLOOD",
        "migration_status": 0,  # 0=normal, 1=migrating, 2=migrated_to_master, 3=rolled_back
        "migration_events_total": 0,
        "attack_events_total": 0
    }

    # 1. Read migration state file
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r") as f:
                mig_data = json.load(f)
                status_str = mig_data.get("status", "")
                if status_str in ("MIGRATED_TO_MASTER", "STAY_ON_MASTER"):
                    state["migration_status"] = 2
                    state["attack_detected"] = 2
                    for w in state["workloads"]:
                        state["workloads"][w]["node"] = "master"
                elif status_str == "ROLLED_BACK_TO_VICTIM":
                    state["migration_status"] = 3
                    state["attack_detected"] = 0
                    for w in state["workloads"]:
                        state["workloads"][w]["node"] = "vgst-04"
        except Exception:
            pass

    # 2. Check detection log for recent attack alerts
    if os.path.exists(DETECTION_LOG):
        try:
            with open(DETECTION_LOG, "r") as f:
                lines = f.readlines()
            for line in reversed(lines[-40:]):
                if "ATTACK CONFIRMED" in line:
                    state["attack_events_total"] += 1
                    state["attack_detected"] = 2
                    break
                elif "Anomaly confirmed" in line or "ATTACK" in line:
                    state["attack_detected"] = 1
        except Exception:
            pass

    # 3. Query kubectl for actual live pod locations if available
    try:
        out = subprocess.check_output(
            ["microk8s", "kubectl", "get", "pods", "-n", "default",
             "-o", "jsonpath={range .items[*]}{.metadata.labels.app}{\"=\"}{.spec.nodeName}{\"=\"}{.status.phase}{\";\"}{end}"],
            stderr=subprocess.DEVNULL, timeout=3
        ).decode()
        for item in out.strip().split(";"):
            if not item: continue
            parts = item.split("=")
            if len(parts) >= 3:
                app_name, node_name, phase = parts[0], parts[1], parts[2]
                if app_name in state["workloads"]:
                    state["workloads"][app_name]["node"] = node_name
                    state["workloads"][app_name]["healthy"] = 1 if phase == "Running" else 0
    except Exception:
        pass

    return state


class MetricsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/metrics", "/"):
            data = get_cluster_state()
            lines = [
                "# HELP b37_node_status Health of Kubernetes cluster nodes (1=Ready, 0=NotReady)",
                "# TYPE b37_node_status gauge"
            ]
            for node, status in data["nodes"].items():
                lines.append(f'b37_node_status{{node="{node}"}} {status}')

            lines.extend([
                "# HELP b37_attack_detected Attack detection status (0=Normal, 1=Warning, 2=Attack Confirmed)",
                "# TYPE b37_attack_detected gauge",
                f'b37_attack_detected{{attack_type="{data["attack_type"]}",victim="vgst-04"}} {data["attack_detected"]}',
                "# HELP b37_migration_status Container migration state (0=Normal, 1=Migrating, 2=MigratedToMaster, 3=RolledBack)",
                "# TYPE b37_migration_status gauge",
                f'b37_migration_status{{source="vgst-04",destination="master"}} {data["migration_status"]}',
                "# HELP b37_workload_node Current host node of each workload",
                "# TYPE b37_workload_node gauge"
            ])

            for w, info in data["workloads"].items():
                curr_node = info.get("node", "unknown")
                for n in ("vgst-04", "master", "nmit-03-b650m-k"):
                    is_active = 1 if n == curr_node else 0
                    lines.append(f'b37_workload_node{{workload="{w}",node="{n}"}} {is_active}')

            lines.extend([
                "# HELP b37_workload_healthy Workload health status (1=Running, 0=Down)",
                "# TYPE b37_workload_healthy gauge"
            ])
            for w, info in data["workloads"].items():
                lines.append(f'b37_workload_healthy{{workload="{w}"}} {info.get("healthy", 1)}')

            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.end_headers()
            self.wfile.write(("\n".join(lines) + "\n").encode())
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


def main():
    print(f"[*] Starting B37 Prometheus Metrics Exporter on port {PORT}...")
    server = HTTPServer(("0.0.0.0", PORT), MetricsHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Exporter stopped.")


if __name__ == "__main__":
    main()
