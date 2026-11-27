"""
B37 Flask Dashboard
Runs on port 5000 on nmit-03-b650m-k (172.17.24.153)
"""

import json
import os
import subprocess
import time
from datetime import datetime

import requests
from flask import Flask

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE_FILE = os.path.join(BASE_DIR, "migration_data", "migration_history", "migration_state.json")
DETECTION_LOG = os.path.join(BASE_DIR, "logs", "detection.log")
MIGRATION_LOG = os.path.join(BASE_DIR, "logs", "migration.log")

VICTIM_NODE = "vgst-04"
VICTIM_IP = "172.17.15.183"
SAFE_NODE = "nmit-03-b650m-k"
SAFE_IP = "172.17.24.153"
APP_PORT = 30080
GRAFANA_URL = f"http://{SAFE_IP}:32300"


# ── helpers ────────────────────────────────────────────────────────────────────

def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def kubectl_pods():
    """Return list of pod dicts with name, status, node."""
    try:
        out = subprocess.check_output(
            ["microk8s", "kubectl", "get", "pods", "-l", "app=attack-target",
             "-o", "jsonpath={range .items[*]}{.metadata.name}|{.status.phase}|{.spec.nodeName}\\n{end}"],
            stderr=subprocess.DEVNULL, timeout=10
        ).decode()
        pods = []
        for line in out.strip().splitlines():
            parts = line.split("|")
            if len(parts) == 3:
                pods.append({"name": parts[0], "status": parts[1], "node": parts[2]})
        return pods
    except Exception:
        return []


def health_check(ip):
    url = f"http://{ip}:{APP_PORT}/healthz"
    try:
        t0 = time.time()
        r = requests.get(url, timeout=5)
        elapsed = round((time.time() - t0) * 1000, 1)
        data = {}
        try:
            data = r.json()
        except Exception:
            pass
        return {
            "ok": r.status_code == 200,
            "status_code": r.status_code,
            "response_ms": elapsed,
            "url": url,
            "data": data,
        }
    except Exception as e:
        return {"ok": False, "status_code": "N/A", "response_ms": "N/A", "url": url, "data": {}, "error": str(e)}


def tail_log(path, n=10):
    try:
        with open(path) as f:
            lines = f.readlines()
        return "".join(lines[-n:]).strip()
    except Exception:
        return "(log not available)"


def last_log_line(path):
    try:
        with open(path) as f:
            lines = [l.strip() for l in f.readlines() if l.strip()]
        return lines[-1] if lines else "(empty)"
    except Exception:
        return "(log not available)"


STATE_COLORS = {
    "Running": "#28a745",
    "Attack Detected": "#dc3545",
    "ATTACK_DETECTED": "#dc3545",
    "Checkpoint Saved": "#fd7e14",
    "CHECKPOINT_SAVED": "#fd7e14",
    "Migration in Progress": "#007bff",
    "MIGRATING": "#007bff",
    "Restoring": "#6f42c1",
    "RESTORING": "#6f42c1",
    "Resumed": "#17a2b8",
    "RESUMED": "#17a2b8",
    "Healthy": "#28a745",
    "NORMAL": "#28a745",
    "SAFE_NODE_MONITORING": "#17a2b8",
    "VERIFYING_DESTINATION": "#ffc107",
    "VERIFYING_ROLLBACK": "#ffc107",
    "MIGRATED": "#007bff",
    "ROLLED_BACK_TO_VICTIM": "#fd7e14",
}


def state_badge(state):
    color = STATE_COLORS.get(state, "#6c757d")
    return (
        f'<span style="background:{color};color:#fff;padding:6px 18px;'
        f'border-radius:20px;font-size:1.1em;font-weight:bold;">{state}</span>'
    )


def render_dashboard():
    state = load_state()
    pods = kubectl_pods()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    app_state = state.get("app_state", state.get("status", "Unknown"))
    active_node = state.get("active_node", "")
    active_ip = state.get("active_node_ip", VICTIM_IP)

    # Node → pod mapping
    victim_pods = [p for p in pods if p["node"] == VICTIM_NODE]
    safe_pods = [p for p in pods if p["node"] == SAFE_NODE]

    # Health check on active node
    health = health_check(active_ip)

    attack_log = tail_log(DETECTION_LOG, 10)
    last_migration = last_log_line(MIGRATION_LOG)

    # Migration table fields
    prev_node = state.get("source_node", state.get("returned_node", "—"))
    dest_node = state.get("returned_node", state.get("active_node", "—"))
    chk_saved = state.get("checkpoint_saved", False)
    chk_items = state.get("checkpoint_items_count", "—")
    chk_reqs = state.get("checkpoint_requests", "—")
    chk_restored = state.get("checkpoint_restored", False)
    mig_start = state.get("migration_start_time", state.get("rollback_timestamp", "—"))
    mig_end = state.get("migration_completion_time", state.get("rollback_timestamp", "—"))

    # Jenkins CI/CD status fields
    JENKINS_BASE = "http://172.17.24.153:32100"
    jenkins_job_name = state.get("jenkins_job", "container-migration")
    jenkins_build_num = state.get("jenkins_build_number", None)
    jenkins_result_raw = state.get("jenkins_build_result", "")
    jenkins_stage_raw = state.get("jenkins_stage", "")
    attack_id_display = state.get("attack_id", state.get("checkpoint_id", "—"))

    jenkins_url_display = f"{JENKINS_BASE}/job/{jenkins_job_name}/"
    jenkins_job_display = jenkins_job_name or "container-migration"
    jenkins_build_num_display = str(jenkins_build_num) if jenkins_build_num else "—"
    jenkins_stage_display = jenkins_stage_raw or "—"

    if jenkins_result_raw == "SUCCESS":
        jenkins_result_display = "✓ SUCCESS"
        jenkins_result_class = "yes"
    elif jenkins_result_raw in ("FAILURE", "ABORTED", "ERROR"):
        jenkins_result_display = f"✗ {jenkins_result_raw}"
        jenkins_result_class = "no"
    elif jenkins_result_raw == "TRIGGERED":
        jenkins_result_display = "▶ RUNNING"
        jenkins_result_class = "ok"
    elif jenkins_stage_raw in ("TRIGGERED", "RUNNING"):
        jenkins_result_display = "▶ IN PROGRESS"
        jenkins_result_class = "ok"
    else:
        jenkins_result_display = "— (not triggered yet)"
        jenkins_result_class = ""

    if jenkins_build_num:
        build_url = state.get("jenkins_url", f"{JENKINS_BASE}/job/{jenkins_job_name}/{jenkins_build_num}/")
        jenkins_build_link = (
            f'<p style="margin-top:10px">'
            f'<a href="{build_url}" target="_blank" style="color:#58a6ff;font-weight:bold">'
            f'🔗 Open Jenkins Build #{jenkins_build_num}</a></p>'
        )
    else:
        jenkins_build_link = (
            f'<p style="margin-top:10px">'
            f'<a href="{JENKINS_BASE}" target="_blank" style="color:#58a6ff">'
            f'🔗 Open Jenkins Dashboard</a></p>'
        )

    def pod_rows(pod_list, node_label, node_ip, is_active):
        bold = "font-weight:bold;color:#28a745;" if is_active else ""
        if not pod_list:
            return f'<tr><td style="{bold}">{node_label} ({node_ip})</td><td>—</td><td>—</td></tr>'
        rows = ""
        for p in pod_list:
            status_color = "#28a745" if p["status"] == "Running" else "#dc3545"
            rows += (
                f'<tr><td style="{bold}">{node_label} ({node_ip})'
                f'{"&nbsp;✦" if is_active else ""}</td>'
                f'<td style="{bold}">{p["name"]}</td>'
                f'<td style="color:{status_color};font-weight:bold;">{p["status"]}</td></tr>'
            )
        return rows

    victim_active = (active_node == VICTIM_NODE)
    safe_active = (active_node == SAFE_NODE)

    html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="5">
  <title>B37 Migration Dashboard</title>
  <style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background:#0d1117; color:#e6edf3; margin:0; padding:20px; }}
    h1   {{ color:#58a6ff; border-bottom:2px solid #30363d; padding-bottom:10px; }}
    h2   {{ color:#79c0ff; margin-top:30px; }}
    .card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:16px; margin-bottom:20px; }}
    table {{ border-collapse:collapse; width:100%; }}
    th    {{ background:#21262d; color:#8b949e; padding:8px 12px; text-align:left; }}
    td    {{ padding:8px 12px; border-top:1px solid #30363d; }}
    .ok   {{ color:#3fb950; font-weight:bold; }}
    .err  {{ color:#f85149; font-weight:bold; }}
    .log  {{ background:#0d1117; border:1px solid #30363d; border-radius:4px;
              font-family:monospace; font-size:0.82em; padding:12px;
              max-height:220px; overflow-y:auto; white-space:pre-wrap; word-break:break-all; }}
    .grafana-btn {{ display:inline-block; background:#e05c0a; color:#fff;
                    padding:10px 24px; border-radius:6px; text-decoration:none;
                    font-weight:bold; font-size:1.05em; }}
    .grafana-btn:hover {{ background:#ff7733; }}
    .ts {{ color:#8b949e; font-size:0.85em; }}
    .yes {{ color:#3fb950; font-weight:bold; }}
    .no  {{ color:#f85149; font-weight:bold; }}
  </style>
</head>
<body>
<h1>🛡️ B37 — Live Migration Dashboard</h1>
<p class="ts">Last refreshed: {now} &nbsp;|&nbsp; Auto-refresh every 5 s</p>

<!-- APPLICATION STATUS -->
<div class="card">
  <h2>📊 Application Status</h2>
  {state_badge(app_state)}
</div>

<!-- NODE STATUS -->
<div class="card">
  <h2>🖥️ Node Status</h2>
  <table>
    <tr><th>Node</th><th>Pod Name</th><th>Pod Status</th></tr>
    {pod_rows(victim_pods, "vgst-04 (Victim)", VICTIM_IP, victim_active)}
    {pod_rows(safe_pods,  "nmit-03-b650m-k (Safe)", SAFE_IP, safe_active)}
  </table>
  <p style="margin-top:10px;">
    <strong>Current application location:</strong>&nbsp;
    <span style="color:#3fb950;font-weight:bold;">{active_node} ({active_ip})</span>
  </p>
</div>

<!-- MIGRATION STATUS -->
<div class="card">
  <h2>🚀 Migration Status</h2>
  <table>
    <tr><th>Field</th><th>Value</th></tr>
    <tr><td>Previous node</td><td>{prev_node}</td></tr>
    <tr><td>Destination node</td><td>{dest_node}</td></tr>
    <tr><td>Checkpoint saved</td>
        <td class="{'yes' if chk_saved else 'no'}">{'Yes ✓' if chk_saved else 'No ✗'}</td></tr>
    <tr><td>Checkpoint items count</td><td>{chk_items}</td></tr>
    <tr><td>Checkpoint requests</td><td>{chk_reqs}</td></tr>
    <tr><td>Restore status</td>
        <td class="{'yes' if chk_restored else 'no'}">{'Restored ✓' if chk_restored else 'Not restored ✗'}</td></tr>
    <tr><td>Migration start time</td><td>{mig_start}</td></tr>
    <tr><td>Migration completion time</td><td>{mig_end}</td></tr>
  </table>
</div>

<!-- JENKINS STATUS -->
<div class="card">
  <h2>⚙️ Jenkins CI/CD Status</h2>
  <table>
    <tr><th>Field</th><th>Value</th></tr>
    <tr><td>Jenkins URL</td><td><a href="{jenkins_url_display}" target="_blank" style="color:#58a6ff">{jenkins_url_display}</a></td></tr>
    <tr><td>Job Name</td><td>{jenkins_job_display}</td></tr>
    <tr><td>Build Number</td><td>{jenkins_build_num_display}</td></tr>
    <tr><td>Build Result</td><td class="{jenkins_result_class}">{jenkins_result_display}</td></tr>
    <tr><td>Pipeline Stage</td><td>{jenkins_stage_display}</td></tr>
    <tr><td>Attack ID</td><td>{attack_id_display}</td></tr>
  </table>
  {jenkins_build_link}
  <p style="margin-top:10px"><strong>Last migration log entry:</strong></p>
  <div class="log">{last_migration or "(no migration log entries yet)"}</div>
</div>

<!-- APPLICATION HEALTH -->
<div class="card">
  <h2>❤️ Application Health</h2>
  <p>Checking: <code>{health['url']}</code></p>
  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>HTTP Status</td>
        <td class="{'ok' if health['ok'] else 'err'}">{health['status_code']}</td></tr>
    <tr><td>Response Time</td><td>{health['response_ms']} ms</td></tr>
    <tr><td>Items Count</td><td>{health['data'].get('items_count', health['data'].get('items', '—'))}</td></tr>
    <tr><td>Requests Served</td><td>{health['data'].get('requests_served', health['data'].get('requests_total', '—'))}</td></tr>
    <tr><td>Resumed Count</td><td>{health['data'].get('resumed_count', health['data'].get('migrations_resumed', '—'))}</td></tr>
    <tr><td>Last Checkpoint</td><td>{health['data'].get('last_checkpoint', '—')}</td></tr>
  </table>
</div>

<!-- GRAFANA -->
<div class="card">
  <h2>📈 Grafana</h2>
  <a class="grafana-btn" href="{GRAFANA_URL}" target="_blank">Open Grafana Dashboard →</a>
</div>

<!-- ATTACK LOG -->
<div class="card">
  <h2>🔍 Attack Detection Log (last 10 lines)</h2>
  <div class="log">{attack_log}</div>
</div>

</body>
</html>"""
    return html


@app.route("/")
def index():
    return render_dashboard()


@app.route("/healthz")
def healthz():
    return {"status": "ok", "dashboard": "b37-flask"}, 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
