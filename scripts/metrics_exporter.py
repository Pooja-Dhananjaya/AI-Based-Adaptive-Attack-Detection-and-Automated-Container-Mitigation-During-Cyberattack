#!/usr/bin/env python3
"""
scripts/metrics_exporter.py — Project B37
Telemetry Exporter for Prometheus & Grafana Integration
Serves cluster status, attack alerts, container locations, checkpoint status,
application response time, and migration events.
"""

import os
import sys
import time
import json
import urllib.request
import subprocess
from http.server import HTTPServer, BaseHTTPRequestHandler

PORT = int(os.getenv("EXPORTER_PORT", "9105"))
APP_NODEPORT = int(os.getenv("APP_NODEPORT", "30080"))
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE_FILE = os.path.join(BASE_DIR, "migration_data", "migration_history", "migration_state.json")
DETECTION_LOG = os.path.join(BASE_DIR, "logs", "detection.log")


def measure_app_response_ms(ip):
    """Measure HTTP GET /healthz latency in milliseconds."""
    url = f"http://{ip}:{APP_NODEPORT}/healthz"
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=2.0) as resp:
            resp.read()
            if resp.status == 200:
                return round((time.monotonic() - t0) * 1000.0, 2)
    except Exception:
        pass
    return -1.0


def get_cluster_state():
    state = {
        "nodes": {"nmit-03-b650m-k": 1, "vgst-04": 1},
        "workloads": {
            "attack-target": {"node": "vgst-04", "healthy": 1}
        },
        "attack_detected": 0,
        "attack_type": "TCP_SYN_FLOOD",
        "migration_status": 0,  # 0=normal, 1=migrating, 2=migrated_to_safe_node, 3=rolled_back
        "migration_events_total": 0,
        "attack_events_total": 0,
        "checkpoint_saved": 0,
        "checkpoint_restored": 0,
        "checkpoint_items_count": 0,
        "app_state": "NORMAL",
        "active_node": "vgst-04",
        "active_ip": "172.17.15.183",
        "jenkins_build_number": 0,
        "jenkins_build_success": -1,
        "jenkins_job": "container-migration",
    }

    # 1. Read migration state file
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r") as f:
                mig_data = json.load(f)
            status_str = mig_data.get("status", "")
            if status_str in ("MIGRATED_TO_MASTER", "STAY_ON_MASTER", "MIGRATED_TO_SAFE"):
                state["migration_status"] = 2
                state["attack_detected"] = 2
                state["active_node"] = mig_data.get("active_node", "nmit-03-b650m-k")
                state["active_ip"] = mig_data.get("active_node_ip", "172.17.24.153")
                for w in state["workloads"]:
                    state["workloads"][w]["node"] = "nmit-03-b650m-k"
            elif status_str == "ROLLED_BACK_TO_VICTIM":
                state["migration_status"] = 3
                state["attack_detected"] = 0
                state["active_node"] = mig_data.get("active_node", "vgst-04")
                state["active_ip"] = mig_data.get("active_node_ip", "172.17.15.183")
                for w in state["workloads"]:
                    state["workloads"][w]["node"] = "vgst-04"
            elif status_str == "MIGRATING":
                state["migration_status"] = 1

            state["migration_events_total"] = int(
                mig_data.get("migration_events_total", mig_data.get("migrations_count", 0)) or 0
            )
            state["checkpoint_saved"] = 1 if mig_data.get("checkpoint_saved") else 0
            state["checkpoint_restored"] = 1 if mig_data.get("checkpoint_restored") else 0
            state["checkpoint_items_count"] = int(mig_data.get("checkpoint_items_count", 0) or 0)
            state["app_state"] = str(mig_data.get("app_state") or "NORMAL")
            if mig_data.get("active_node"):
                state["active_node"] = mig_data["active_node"]
            if mig_data.get("active_node_ip"):
                state["active_ip"] = mig_data["active_node_ip"]
            # Jenkins CI/CD metrics
            state["jenkins_build_number"] = int(mig_data.get("jenkins_build_number", 0) or 0)
            _jresult = str(mig_data.get("jenkins_build_result", "") or "")
            state["jenkins_build_success"] = (
                1 if _jresult == "SUCCESS" else
                0 if _jresult in ("FAILURE", "ABORTED", "ERROR") else -1
            )
            state["jenkins_job"] = str(mig_data.get("jenkins_job", "container-migration") or "container-migration")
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
            if not item:
                continue
            parts = item.split("=")
            if len(parts) >= 3:
                app_name, node_name, phase = parts[0], parts[1], parts[2]
                if app_name in state["workloads"]:
                    state["workloads"][app_name]["node"] = node_name
                    state["workloads"][app_name]["healthy"] = 1 if phase == "Running" else 0
                    state["active_node"] = node_name
                    state["active_ip"] = "172.17.24.153" if node_name == "nmit-03-b650m-k" else "172.17.15.183"
    except Exception:
        pass

    state["app_response_ms"] = measure_app_response_ms(state["active_ip"])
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
                "# HELP b37_migration_status Container migration state (0=Normal, 1=Migrating, 2=MigratedToSafeNode, 3=RolledBack)",
                "# TYPE b37_migration_status gauge",
                f'b37_migration_status{{source="vgst-04",destination="nmit-03-b650m-k"}} {data["migration_status"]}',
                "# HELP b37_migration_events_total Total number of migration events recorded",
                "# TYPE b37_migration_events_total counter",
                f'b37_migration_events_total {data["migration_events_total"]}',
                "# HELP b37_workload_node Current host node of each workload",
                "# TYPE b37_workload_node gauge"
            ])

            for w, info in data["workloads"].items():
                curr_node = info.get("node", "unknown")
                for n in ("vgst-04", "nmit-03-b650m-k"):
                    is_active = 1 if n == curr_node else 0
                    lines.append(f'b37_workload_node{{workload="{w}",node="{n}"}} {is_active}')

            lines.extend([
                "# HELP b37_workload_healthy Workload health status (1=Running, 0=Down)",
                "# TYPE b37_workload_healthy gauge"
            ])
            for w, info in data["workloads"].items():
                lines.append(f'b37_workload_healthy{{workload="{w}"}} {info.get("healthy", 1)}')

            lines.extend([
                "# HELP b37_checkpoint_saved Whether application checkpoint was saved (1=Yes, 0=No)",
                "# TYPE b37_checkpoint_saved gauge",
                f'b37_checkpoint_saved{{deployment="attack-target"}} {data["checkpoint_saved"]}',
                "# HELP b37_checkpoint_restored Whether application checkpoint was restored (1=Yes, 0=No)",
                "# TYPE b37_checkpoint_restored gauge",
                f'b37_checkpoint_restored{{deployment="attack-target"}} {data["checkpoint_restored"]}',
                "# HELP b37_checkpoint_items_count Number of items preserved in application checkpoint",
                "# TYPE b37_checkpoint_items_count gauge",
                f'b37_checkpoint_items_count{{deployment="attack-target"}} {data["checkpoint_items_count"]}',
                "# HELP b37_app_response_ms HTTP GET /healthz response time in milliseconds (-1 if unreachable)",
                "# TYPE b37_app_response_ms gauge",
                f'b37_app_response_ms{{node="{data["active_node"]}",ip="{data["active_ip"]}"}} {data["app_response_ms"]}',
                "# HELP b37_app_state Current application lifecycle state enum",
                "# TYPE b37_app_state gauge",
            ])
            known_states = {"NORMAL", "MIGRATING", "MIGRATED", "ROLLED_BACK", "UNDER_ATTACK"}
            known_states.add(data["app_state"])
            for st in sorted(known_states):
                val = 1 if st == data["app_state"] else 0
                lines.append(f'b37_app_state{{state="{st}"}} {val}')

            jjob = data["jenkins_job"]
            lines.extend([
                "# HELP b37_jenkins_build_number Last Jenkins build number triggered for migration",
                "# TYPE b37_jenkins_build_number gauge",
                f'b37_jenkins_build_number{{job="{jjob}"}} {data["jenkins_build_number"]}',
                "# HELP b37_jenkins_build_success Last Jenkins build result (1=SUCCESS, 0=FAILURE, -1=Unknown)",
                "# TYPE b37_jenkins_build_success gauge",
                f'b37_jenkins_build_success{{job="{jjob}"}} {data["jenkins_build_success"]}',
            ])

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
