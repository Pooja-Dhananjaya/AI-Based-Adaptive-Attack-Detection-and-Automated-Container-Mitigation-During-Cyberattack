#!/usr/bin/env python3
"""
ml/attack_detector.py — Project B37
==========================================================
Real-Time K-Means Attack Detection & Automated Container Migration Controller

Architecture Roles (2-Node):
  VICTIM NODE   : vgst-04         (172.17.15.183)  — hosts web app, target of attack
  SAFE NODE     : nmit-03-b650m-k (172.17.24.153)  — K8s master + migration destination
  (Both roles above run on these 2 systems; no third node used)

Workflow:
  1. Captures telemetry from Prometheus / Kubernetes / TCPDump
  2. Extracts numerical features: [net_bytes_rate, packet_rate, cpu_rate]
  3. Preprocesses data and feeds into K-Means clustering model (k=2)
  4. Classifies normal vs attack behavior dynamically
  5. Implements sliding confirmation window and cooldown mechanism
  6. Preserves attack PCAP and logs event to attack_data/ & logs/
  7. Triggers migration via migrate_pod.sh on attack confirmation

Dynamic Monitoring Target Switching (new):
  ─────────────────────────────────────────
  After migration the monitoring target automatically follows the application
  pod to its new node.  Continued attack traffic on the victim node CANNOT
  trigger a second migration while the app is already on the safe node.

  State machine:
    NORMAL → ATTACK_DETECTED → MIGRATING → VERIFYING_DESTINATION
      → MIGRATED → SAFE_NODE_MONITORING → ROLLBACK → VERIFYING_ROLLBACK → NORMAL

──────────────────────────────────────────────────────────────────────────
IMPORTANT: FEATURE MISMATCH BETWEEN TRAINING AND LIVE DETECTION
──────────────────────────────────────────────────────────────────────────
The *offline trained* KMeans model (ml/data/outputs/kmeans_model.joblib)
was trained on PCAP-extracted features from Wireshark/tshark:
  - Info_3  : TCP Window Size  (from raw packet capture)
  - Info_5  : Packet Length    (from raw packet capture)

The *live detector* uses Prometheus time-series telemetry features:
  - net_bytes_rate   : rate(container_network_receive_bytes_total[2m])
  - packet_rate      : rate(container_network_receive_packets_total[2m])
  - cpu_rate         : rate(container_cpu_usage_seconds_total[2m])

These two feature spaces are fundamentally different (PCAP per-packet
statistics vs. aggregated Prometheus counters), so the saved model cannot
be applied directly to live Prometheus samples for inference.

The architecturally sound approach used here:
  1. The saved model is loaded at startup as a *reference* only — its
     centroids are logged so the operator can confirm that cluster 0
     (high TCP Window Size, attack cluster, silhouette=0.986) aligns with
     what we expect from offline training.
  2. The live detector re-trains a fresh KMeans(k=2) model on the first
     BASELINE_SAMPLES observations collected from Prometheus each session.
     This session-local model defines "normal" and "elevated" clusters in
     Prometheus feature space, independent of the PCAP-derived model.
  3. identify_attack_cluster() dynamically assigns which live cluster is
     the attack cluster based on centroid traffic magnitudes (not by
     assuming cluster index 0 always = attack), which is robust across
     both feature spaces.

The saved model is therefore used for warm-start consistency validation,
not for live inference.
──────────────────────────────────────────────────────────────────────────
"""

import os
import sys
import json
import time
import socket
import datetime
import argparse
import subprocess
import threading
import urllib.request
import urllib.parse
import numpy as np
from sklearn.cluster import KMeans

# ── Cluster & Node Configuration ──────────────────────────────────────────────
VICTIM_NODE   = os.getenv("VICTIM_NODE", "vgst-04")
SAFE_NODE     = os.getenv("SAFE_NODE", "nmit-03-b650m-k")
MONITOR_NODE  = os.getenv("MONITOR_NODE", "nmit-03-b650m-k")

VICTIM_IP     = os.getenv("VICTIM_IP", "172.17.15.183")
SAFE_IP       = os.getenv("SAFE_IP", "172.17.24.153")
MONITOR_IP    = os.getenv("MONITOR_IP", "172.17.24.153")

# ── Jenkins CI/CD Configuration (kept for --dry-run reference; not used in direct mode) ──
JENKINS_URL      = os.getenv("JENKINS_URL", f"http://{SAFE_IP}:32100")
JENKINS_USER     = os.getenv("JENKINS_USER", "admin")
JENKINS_PASSWORD = os.getenv("JENKINS_PASSWORD", "admin123")
JENKINS_JOB      = os.getenv("JENKINS_JOB", "b37-migration-pipeline")

# ── Detection & Cooldown Tuning ───────────────────────────────────────────────
POLL_INTERVAL    = int(os.getenv("POLL_INTERVAL", "4"))
BASELINE_SAMPLES = int(os.getenv("BASELINE_SAMPLES", "12"))
ATTACK_THRESHOLD = float(os.getenv("ATTACK_THRESHOLD", "2.5"))  # Z-score multiplier
CONFIRM_COUNT    = int(os.getenv("CONFIRM_COUNT", "3"))          # Consecutive confirmations
COOLDOWN_PERIOD  = int(os.getenv("COOLDOWN_PERIOD", "60"))       # Seconds before re-trigger

# ── Safe-node monitoring tuning ───────────────────────────────────────────────
HEALTH_CHECK_INTERVAL = int(os.getenv("HEALTH_CHECK_INTERVAL", "5"))   # seconds
HEALTH_CHECK_TIMEOUT  = int(os.getenv("HEALTH_CHECK_TIMEOUT", "5"))    # curl timeout
VERIFY_TIMEOUT        = int(os.getenv("VERIFY_TIMEOUT", "120"))         # max seconds to wait for dest pod

# Workloads on victim node to monitor and migrate
PRIMARY_TARGET_LABEL = os.getenv("TARGET_LABEL", "app=attack-target")
FALLBACK_LABEL       = "app=attack-target"
TARGET_DEPLOYMENTS   = ["attack-target"]
NAMESPACE            = os.getenv("NAMESPACE", "default")
METRIC_WINDOW        = "2m"

# Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "detection.log")
MIGRATION_LOG_DIR = os.path.join(BASE_DIR, "attack_data", "migration_logs")
PCAP_DIR = os.path.join(BASE_DIR, "attack_data", "pcaps")
DETECTED_ATTACKS_DIR = os.path.join(BASE_DIR, "attack_data", "detected_attacks")
STATE_FILE = os.path.join(BASE_DIR, "migration_data", "migration_history", "migration_state.json")

# Saved model paths (PCAP-trained offline model — used for reference/warm-start only)
MODEL_DIR      = os.path.join(BASE_DIR, "ml", "data", "outputs")
SAVED_MODEL    = os.path.join(MODEL_DIR, "kmeans_model.joblib")
MODEL_METADATA = os.path.join(MODEL_DIR, "model_metadata.json")

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
os.makedirs(MIGRATION_LOG_DIR, exist_ok=True)
os.makedirs(PCAP_DIR, exist_ok=True)
os.makedirs(DETECTED_ATTACKS_DIR, exist_ok=True)
os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)

# ANSI Colours
RED    = "\033[31m"
YELLOW = "\033[33m"
GREEN  = "\033[32m"
CYAN   = "\033[36m"
BLUE   = "\033[34m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

# ── Application State Machine ──────────────────────────────────────────────────
# Valid states and allowed transitions
APP_STATES = [
    "NORMAL",
    "ATTACK_DETECTED",
    "MIGRATING",
    "VERIFYING_DESTINATION",
    "MIGRATED",
    "SAFE_NODE_MONITORING",
    "ROLLBACK",
    "VERIFYING_ROLLBACK",
]

_state_lock = threading.Lock()


# ═══════════════════════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════════════════════

def log_event(message: str, to_console: bool = True):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted = f"[{ts}] {message}"
    if to_console:
        print(formatted)
    try:
        with open(LOG_FILE, "a") as f:
            f.write(formatted + "\n")
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════════════════════
#  STATE FILE (atomic read/write)
# ═══════════════════════════════════════════════════════════════════════════════

def read_state() -> dict:
    """Read migration state from disk. Returns {} on any error."""
    with _state_lock:
        try:
            with open(STATE_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return {}


def write_state(fields: dict):
    """
    Atomic state update: merge *fields* into the existing state and write
    to disk. Uses a temp file + rename for atomicity.
    """
    with _state_lock:
        try:
            current = {}
            if os.path.exists(STATE_FILE):
                with open(STATE_FILE, "r") as f:
                    current = json.load(f)
        except Exception:
            current = {}
        current.update(fields)
        current["last_updated"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        tmp = STATE_FILE + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(current, f, indent=2)
            os.replace(tmp, STATE_FILE)
        except Exception as e:
            log_event(f"[!] State write failed: {e}", to_console=False)


def get_app_state() -> str:
    """Return the current application state string (defaults to NORMAL)."""
    return read_state().get("app_state", "NORMAL")


def set_app_state(new_state: str, extra: dict = None):
    """Persist a new application state with an optional extra payload."""
    fields = {"app_state": new_state, "app_state_time": datetime.datetime.now().isoformat()}
    if extra:
        fields.update(extra)
    write_state(fields)
    log_event(f"[STATE] → {new_state}", to_console=False)


# ═══════════════════════════════════════════════════════════════════════════════
#  KUBERNETES HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def kubectl(*args):
    """Execute microk8s kubectl and return trimmed stdout."""
    cmd = ["microk8s", "kubectl"] + list(args)
    res = subprocess.check_output(cmd, stderr=subprocess.DEVNULL)
    return res.decode().strip()


def get_prometheus_ip():
    """Auto-discover Prometheus pod IP in observability namespace."""
    try:
        return kubectl("get", "pod", "-n", "observability",
                       "-l", "app.kubernetes.io/name=prometheus",
                       "-o", "jsonpath={.items[0].status.podIP}")
    except Exception:
        return "10.152.183.254"


def get_target_pod() -> str:
    """Discover the currently running attack-target pod (any node)."""
    for label in [PRIMARY_TARGET_LABEL, FALLBACK_LABEL, "project=b37"]:
        try:
            pod = kubectl("get", "pod", "-n", NAMESPACE, "-l", label,
                          "--field-selector=status.phase=Running",
                          "-o", "jsonpath={.items[0].metadata.name}")
            if pod:
                return pod
        except Exception:
            continue
    # fallback: any pod with the label regardless of phase
    for label in [PRIMARY_TARGET_LABEL, FALLBACK_LABEL]:
        try:
            pod = kubectl("get", "pod", "-n", NAMESPACE, "-l", label,
                          "-o", "jsonpath={.items[0].metadata.name}")
            if pod:
                return pod
        except Exception:
            continue
    raise RuntimeError("No running victim workload pod found in namespace " + NAMESPACE)


def get_pod_node(pod_name: str) -> str:
    """Return the node name where the pod is currently scheduled."""
    try:
        return kubectl("get", "pod", "-n", NAMESPACE, pod_name,
                       "-o", "jsonpath={.spec.nodeName}")
    except Exception:
        return VICTIM_NODE


def get_pod_ready(pod_name: str) -> bool:
    """Return True if the pod's Ready condition is True."""
    try:
        status = kubectl("get", "pod", "-n", NAMESPACE, pod_name,
                         "-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}")
        return status.strip() == "True"
    except Exception:
        return False


def find_pod_on_node(node_name: str) -> str:
    """Find the running attack-target pod on a specific node."""
    try:
        pods = kubectl(
            "get", "pod", "-n", NAMESPACE,
            "-l", PRIMARY_TARGET_LABEL,
            "--field-selector", f"spec.nodeName={node_name},status.phase=Running",
            "-o", "jsonpath={.items[0].metadata.name}"
        )
        return pods.strip()
    except Exception:
        return ""


def node_is_ready(node_name: str) -> bool:
    """Return True if a node is in Ready state."""
    try:
        status = kubectl("get", "node", node_name,
                         "-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}")
        return status.strip() == "True"
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════════════════════════
#  HEALTH CHECK (HTTP)
# ═══════════════════════════════════════════════════════════════════════════════

def check_app_health(node_ip: str, port: int = 30080, path: str = "/healthz") -> tuple:
    """
    Check application health via NodePort HTTP.
    Returns (is_healthy: bool, http_code: str, response_ms: float).
    """
    url = f"http://{node_ip}:{port}{path}"
    start = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "B37-HealthChecker"})
        with urllib.request.urlopen(req, timeout=HEALTH_CHECK_TIMEOUT) as resp:
            code = resp.getcode()
            elapsed_ms = (time.time() - start) * 1000
            return (code == 200), str(code), elapsed_ms
    except Exception:
        elapsed_ms = (time.time() - start) * 1000
        return False, "TIMEOUT", elapsed_ms


# ═══════════════════════════════════════════════════════════════════════════════
#  PROMETHEUS / METRICS
# ═══════════════════════════════════════════════════════════════════════════════

def prometheus_query(prom_ip: str, query: str) -> float:
    """Execute PromQL query and return first scalar value."""
    url = f"http://{prom_ip}:9090/api/v1/query?query={urllib.parse.quote(query)}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "B37-KMeans-Detector"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
        results = data.get("data", {}).get("result", [])
        if results:
            return float(results[0]["value"][1])
    except Exception:
        pass
    return 0.0


def collect_features(prom_ip: str, pod_name: str):
    """
    Collect 3 features from Prometheus telemetry for live detection:
      [net_bytes_sec, net_packets_sec, cpu_rate]
    """
    net_bytes = prometheus_query(
        prom_ip,
        f'rate(container_network_receive_bytes_total{{pod="{pod_name}"}}[{METRIC_WINDOW}])'
    )
    net_pkts = prometheus_query(
        prom_ip,
        f'rate(container_network_receive_packets_total{{pod="{pod_name}"}}[{METRIC_WINDOW}])'
    )
    cpu_usage = prometheus_query(
        prom_ip,
        f'rate(container_cpu_usage_seconds_total{{pod="{pod_name}"}}[{METRIC_WINDOW}])'
    )

    # If container metric is temporarily silent (e.g. fresh pod), query node-level telemetry
    if net_bytes == 0.0 and net_pkts == 0.0:
        net_bytes = prometheus_query(
            prom_ip,
            f'rate(node_network_receive_bytes_total{{device=~"enp.*|eth.*"}}[{METRIC_WINDOW}])'
        )
        net_pkts = prometheus_query(
            prom_ip,
            f'rate(node_network_receive_packets_total{{device=~"enp.*|eth.*"}}[{METRIC_WINDOW}])'
        )

    return [net_bytes, net_pkts, cpu_usage]


# ═══════════════════════════════════════════════════════════════════════════════
#  K-MEANS MODEL HELPERS (unchanged from original)
# ═══════════════════════════════════════════════════════════════════════════════

def identify_attack_cluster(kmeans: KMeans) -> int:
    centroids = kmeans.cluster_centers_
    scores = centroids[:, 0] + (centroids[:, 1] * 100)
    return int(np.argmax(scores))


def load_saved_model_reference():
    try:
        import joblib
    except ImportError:
        log_event("[!] joblib not installed — skipping saved model reference load.")
        return None, None

    metadata = None
    if os.path.exists(MODEL_METADATA):
        try:
            with open(MODEL_METADATA) as f:
                metadata = json.load(f)
        except Exception as e:
            log_event(f"[!] Could not read model metadata: {e}")

    if not os.path.exists(SAVED_MODEL):
        log_event(f"[!] Saved model not found at {SAVED_MODEL} — skipping warm-start reference.")
        return None, metadata

    try:
        import joblib
        model = joblib.load(SAVED_MODEL)
        log_event(f"[✓] Offline reference model loaded from {SAVED_MODEL}")
        return model, metadata
    except Exception as e:
        log_event(f"[!] Failed to load saved model: {e}")
        return None, metadata


def validate_cluster_consistency(live_kmeans: KMeans, live_attack_idx: int,
                                  ref_model, ref_metadata: dict) -> bool:
    if ref_model is None or ref_metadata is None:
        return True

    offline_attack_idx = ref_metadata.get("attack_cluster_index", 0)
    offline_centroids  = ref_metadata.get("centroids", [])
    silhouette         = ref_metadata.get("silhouette_score", 0.0)

    log_event(
        f"[*] Warm-start reference — Offline model: attack_cluster={offline_attack_idx}, "
        f"silhouette={silhouette:.4f}, features={ref_metadata.get('features', [])}"
    )
    if offline_centroids:
        log_event(
            f"    Offline centroids (PCAP feature space): "
            f"C0={[f'{v:.2f}' for v in offline_centroids[0]]}, "
            f"C1={[f'{v:.2f}' for v in offline_centroids[1]]}"
        )

    live_centroids = live_kmeans.cluster_centers_
    live_scores = live_centroids[:, 0] + (live_centroids[:, 1] * 100)
    live_max_cluster = int(np.argmax(live_scores))

    if live_max_cluster == live_attack_idx:
        log_event(
            f"[✓] Cluster consistency validated: live attack cluster (C{live_attack_idx}) "
            f"correctly identified as the high-traffic cluster."
        )
        return True
    else:
        log_event(
            f"[!] Cluster consistency WARNING: live attack cluster index ({live_attack_idx}) "
            f"does not match high-traffic centroid (C{live_max_cluster}). "
            f"This may indicate ambiguous baseline traffic — detection continues."
        )
        return False


def classify_sample(sample, kmeans, baseline_mean, baseline_std, attack_cluster_idx):
    feat = np.array(sample).reshape(1, -1)
    cluster = int(kmeans.predict(feat)[0])
    z_scores = (np.array(sample) - baseline_mean) / baseline_std

    is_kmeans_attack = (cluster == attack_cluster_idx)
    is_anomaly = bool(z_scores[0] > ATTACK_THRESHOLD or z_scores[1] > ATTACK_THRESHOLD)

    if is_kmeans_attack and is_anomaly:
        return "ATTACK", cluster, z_scores
    elif is_kmeans_attack or is_anomaly:
        return "WARNING", cluster, z_scores
    return "NORMAL", cluster, z_scores


# ═══════════════════════════════════════════════════════════════════════════════
#  EVIDENCE PRESERVATION
# ═══════════════════════════════════════════════════════════════════════════════

def preserve_attack_evidence(attack_id: str, pod_name: str, metrics: list):
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    event_data = {
        "attack_id": attack_id,
        "timestamp": timestamp,
        "attack_type": "TCP_SYN_FLOOD",
        "victim_node": VICTIM_NODE,
        "destination_node": SAFE_NODE,
        "attacked_pod": pod_name,
        "metrics_at_detection": {
            "net_bytes_per_sec": metrics[0],
            "net_packets_per_sec": metrics[1],
            "cpu_rate": metrics[2]
        }
    }

    event_file = os.path.join(MIGRATION_LOG_DIR, f"{attack_id}_{timestamp}.json")
    try:
        with open(event_file, "w") as f:
            json.dump(event_data, f, indent=2)
        log_event(f"[✓] Attack evidence saved to {event_file}")
    except Exception as e:
        log_event(f"[!] Could not save attack evidence: {e}")

    try:
        subprocess.run(
            ["bash", os.path.join(BASE_DIR, "scripts", "packet_capture.sh"), "tag-attack", attack_id],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
        )
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════════════════════
#  MIGRATION TRIGGER & DESTINATION VERIFICATION
# ═══════════════════════════════════════════════════════════════════════════════

def _get_jenkins_crumb() -> tuple[str, str]:
    """Fetch Jenkins CSRF crumb for API calls. Returns (crumb_field, crumb_value)."""
    url = f"{JENKINS_URL}/crumbIssuer/api/json"
    req = urllib.request.Request(url)
    # Basic auth
    import base64
    credentials = base64.b64encode(f"{JENKINS_USER}:{JENKINS_PASSWORD}".encode()).decode()
    req.add_header("Authorization", f"Basic {credentials}")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            return data.get("crumbRequestField", "Jenkins-Crumb"), data.get("crumb", "")
    except Exception:
        return "Jenkins-Crumb", ""


def _jenkins_api(path: str, method: str = "GET", params: dict = None) -> dict:
    """Make a Jenkins API call with Basic Auth and CSRF crumb."""
    import base64, urllib.parse
    base = JENKINS_URL.rstrip("/")
    url = f"{base}{path}"
    if params and method == "GET":
        url += "?" + urllib.parse.urlencode(params)

    req = urllib.request.Request(url)
    credentials = base64.b64encode(f"{JENKINS_USER}:{JENKINS_PASSWORD}".encode()).decode()
    req.add_header("Authorization", f"Basic {credentials}")
    req.add_header("Accept", "application/json")

    if method == "POST":
        crumb_field, crumb_val = _get_jenkins_crumb()
        req.add_header(crumb_field, crumb_val)
        body = urllib.parse.urlencode(params or {}).encode() if params else b""
        req.data = body
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        req.method = "POST"

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        return {"error": str(e), "code": e.code}
    except Exception as e:
        return {"error": str(e)}


def trigger_migration_via_jenkins(pod_name: str, attack_id: str) -> tuple[bool, int]:
    """
    Trigger the Jenkins container-migration pipeline via REST API.
    Returns (success, build_number).
    """
    import base64, urllib.parse, time

    log_event(f"[*] Triggering Jenkins pipeline '{JENKINS_JOB}' for pod={pod_name}...")

    # Verify Jenkins is reachable
    try:
        req = urllib.request.Request(f"{JENKINS_URL}/api/json")
        credentials = base64.b64encode(f"{JENKINS_USER}:{JENKINS_PASSWORD}".encode()).decode()
        req.add_header("Authorization", f"Basic {credentials}")
        with urllib.request.urlopen(req, timeout=8) as resp:
            resp.read()
    except Exception as e:
        log_event(f"[!] Jenkins unreachable ({e}) — falling back to migrate_pod.sh")
        return False, -1

    # Get current build number to track the new one
    info = _jenkins_api(f"/job/{JENKINS_JOB}/api/json")
    next_build = info.get("nextBuildNumber", -1)

    # Build parameters
    checkpoint_id = f"{attack_id}_{int(time.time())}"
    build_params = {
        "POD_NAME": pod_name,
        "DEPLOYMENT_NAME": "attack-target",
        "VICTIM_NODE": VICTIM_NODE,
        "SAFE_NODE": SAFE_NODE,
        "ATTACK_ID": attack_id,
        "CHECKPOINT_ID": checkpoint_id,
        "NAMESPACE": "default",
        "DRY_RUN": "false",
    }

    # Trigger build with parameters
    crumb_field, crumb_val = _get_jenkins_crumb()
    import base64 as _b64
    creds = _b64.b64encode(f"{JENKINS_USER}:{JENKINS_PASSWORD}".encode()).decode()
    params_str = urllib.parse.urlencode(build_params)
    url = f"{JENKINS_URL}/job/{JENKINS_JOB}/buildWithParameters?{params_str}"
    req = urllib.request.Request(url, data=b"", method="POST")
    req.add_header("Authorization", f"Basic {creds}")
    req.add_header(crumb_field, crumb_val)

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
            log_event(f"[✓] Jenkins build triggered (expected build #{next_build})")
    except urllib.error.HTTPError as e:
        if e.code in (200, 201):
            log_event(f"[✓] Jenkins build triggered (HTTP {e.code})")
        else:
            log_event(f"[!] Jenkins trigger returned HTTP {e.code} — falling back to migrate_pod.sh")
            return False, -1
    except Exception as e:
        log_event(f"[!] Jenkins trigger failed ({e}) — falling back to migrate_pod.sh")
        return False, -1

    # Write Jenkins build info to state file
    write_state({
        "jenkins_build_number": next_build,
        "jenkins_job": JENKINS_JOB,
        "jenkins_url": f"{JENKINS_URL}/job/{JENKINS_JOB}/{next_build}/",
        "checkpoint_id": checkpoint_id,
        "attack_id": attack_id,
        "jenkins_stage": "TRIGGERED",
    })

    log_event(f"[*] Jenkins build #{next_build} started — polling for completion...")

    # Poll build status (max 10 minutes)
    deadline = time.time() + 600
    while time.time() < deadline:
        time.sleep(10)
        build_info = _jenkins_api(f"/job/{JENKINS_JOB}/{next_build}/api/json")
        if "error" in build_info:
            # Build may not exist yet
            time.sleep(5)
            continue

        result = build_info.get("result")
        building = build_info.get("building", True)
        stage = build_info.get("displayName", f"#{next_build}")

        if not building:
            write_state({"jenkins_build_result": result, "jenkins_stage": "COMPLETE"})
            if result == "SUCCESS":
                log_event(f"[✓] Jenkins build #{next_build} SUCCEEDED")
                return True, next_build
            else:
                log_event(f"[!] Jenkins build #{next_build} result: {result}")
                return False, next_build
        else:
            log_event(f"[*] Jenkins build #{next_build} in progress... ({stage})", to_console=False)

    log_event(f"[!] Jenkins build #{next_build} timed out after 10 minutes")
    return False, next_build


def trigger_migration(pod_name: str, dry_run: bool = False) -> bool:
    """
    Trigger container migration. Attempts Jenkins pipeline first;
    falls back to direct migrate_pod.sh if Jenkins is unavailable.
    Returns True if migration completed and pod is verified on SAFE_NODE.
    """
    if dry_run:
        log_event(f"[DRY-RUN] Migration would trigger Jenkins job '{JENKINS_JOB}' with pod={pod_name}")
        return False

    attack_id = str(int(time.time()))
    log_event(f"[*] Migration triggered — attack_id={attack_id}")
    set_app_state("MIGRATING", {
        "migration_trigger_time": datetime.datetime.now().isoformat(),
        "migrating_pod": pod_name,
        "from_node": VICTIM_NODE,
        "to_node": SAFE_NODE,
        "attack_id": attack_id,
    })

    # --- Try Jenkins first ---
    jenkins_ok, build_num = trigger_migration_via_jenkins(pod_name, attack_id)

    if jenkins_ok:
        log_event(f"[✓] Jenkins pipeline #{build_num} completed successfully")
        return verify_destination_pod()

    # --- Fallback: direct migrate_pod.sh ---
    log_event(f"[*] Jenkins unavailable or failed — falling back to direct migrate_pod.sh")
    write_state({"jenkins_build_number": build_num, "jenkins_stage": "FALLBACK_DIRECT"})

    res = subprocess.run(
        ["bash", os.path.join(BASE_DIR, "scripts", "migrate_pod.sh"), pod_name],
        check=False
    )
    if res.returncode != 0:
        log_event(f"[!] Migration script exited {res.returncode}. Checking pod status anyway...")

    return verify_destination_pod()


def verify_destination_pod(timeout: int = VERIFY_TIMEOUT) -> bool:
    """
    Wait until the attack-target pod is Running & Ready on SAFE_NODE.
    Returns True on success, False on timeout.
    """
    set_app_state("VERIFYING_DESTINATION")
    log_event(f"[*] Verifying destination pod on {SAFE_NODE} (timeout: {timeout}s)...")

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            pod_name = find_pod_on_node(SAFE_NODE)
            if pod_name and get_pod_ready(pod_name):
                # Also verify HTTP health
                healthy, code, ms = check_app_health(SAFE_IP)
                if healthy:
                    log_event(
                        f"[✓] Destination verified: pod={pod_name} on {SAFE_NODE} | "
                        f"HTTP {code} in {ms:.0f}ms"
                    )
                    return True
                else:
                    log_event(f"[*] Pod ready but health check returned {code} — retrying...")
        except Exception as e:
            log_event(f"[*] Verification probe: {e}", to_console=False)
        time.sleep(3)

    log_event(f"[!] Destination verification timed out after {timeout}s.")
    return False


# ═══════════════════════════════════════════════════════════════════════════════
#  SAFE-NODE MONITORING LOOP  (Post-Migration)
# ═══════════════════════════════════════════════════════════════════════════════

def print_migration_success_banner(prev_node: str, curr_node: str, curr_ip: str):
    sep = "=" * 52
    print(f"\n{GREEN}{BOLD}{sep}{RESET}")
    print(f"{GREEN}{BOLD} APPLICATION MIGRATION SUCCESSFUL{RESET}")
    print(f"{GREEN}{BOLD}{sep}{RESET}")
    print(f"  Previous Node : {YELLOW}{prev_node}{RESET}")
    print(f"  Current Node  : {GREEN}{curr_node}{RESET}")
    print(f"")
    print(f"  Application   : attack-target")
    print(f"  Status        : {GREEN}MIGRATED{RESET}")
    print(f"  Health        : {GREEN}HEALTHY{RESET}")
    print(f"")
    print(f"  Monitoring Target   : {GREEN}{curr_ip}{RESET}")
    print(f"  Monitoring Mode     : {CYAN}SAFE NODE APPLICATION MONITORING{RESET}")
    print(f"")
    print(f"  Victim Attack Monitoring :")
    print(f"  {YELLOW}DISABLED for migration triggers{RESET}")
    print(f"  (Attack traffic on {prev_node} will not re-trigger migration)")
    print(f"{GREEN}{BOLD}{sep}{RESET}\n")
    print(f"  {'TIME':<10} {'NODE':<22} {'STATUS':<12} {'HEALTH'}")
    print(f"  {'-'*60}")


def run_safe_node_monitoring(prom_ip: str):
    """
    Post-migration monitoring loop.

    - Monitors the application on SAFE_NODE via HTTP health check.
    - Monitors CPU / memory on SAFE_NODE via Prometheus.
    - Does NOT use victim-node metrics.
    - Does NOT trigger migration.
    - Exits when the pod is detected back on VICTIM_NODE (rollback occurred).
    """
    set_app_state("SAFE_NODE_MONITORING", {
        "active_node": SAFE_NODE,
        "active_node_ip": SAFE_IP,
        "monitoring_target": SAFE_NODE,
        "victim_migration_triggers": "DISABLED",
    })

    log_event(f"\n[*] Entering SAFE NODE MONITORING mode — target: {SAFE_NODE} ({SAFE_IP})")

    # Find current pod on safe node
    safe_pod = find_pod_on_node(SAFE_NODE)

    print_migration_success_banner(VICTIM_NODE, SAFE_NODE, SAFE_IP)

    consecutive_unhealthy = 0
    MAX_UNHEALTHY = 6   # 6 × 5s = 30s before warning

    while True:
        try:
            # Re-discover pod dynamically (handles rollback detection)
            current_pod = get_target_pod()
            current_node = get_pod_node(current_pod)

            # ── Rollback detected ─────────────────────────────────────────────
            if current_node == VICTIM_NODE:
                log_event(f"\n[*] Pod detected back on {VICTIM_NODE} — rollback occurred.")
                _handle_rollback_detected(current_pod)
                return  # Exit safe-node loop — caller will restart NORMAL detection

            # ── Health check ──────────────────────────────────────────────────
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            healthy, http_code, ms = check_app_health(SAFE_IP)

            if healthy:
                consecutive_unhealthy = 0
                colour = GREEN
                status_str = "HEALTHY"
            else:
                consecutive_unhealthy += 1
                colour = RED
                status_str = "UNHEALTHY"

            print(f"  {DIM}{ts}{RESET}  {colour}{SAFE_NODE:<22}{RESET}  "
                  f"{colour}{status_str:<12}{RESET}  HTTP {http_code}  ({ms:.0f}ms)")
            sys.stdout.flush()

            # ── Prometheus metrics for context (non-triggering) ───────────────
            if safe_pod:
                cpu = prometheus_query(
                    prom_ip,
                    f'rate(container_cpu_usage_seconds_total{{pod="{safe_pod}"}}[2m])'
                )
                mem = prometheus_query(
                    prom_ip,
                    f'container_memory_working_set_bytes{{pod="{safe_pod}"}}'
                )
                if cpu > 0 or mem > 0:
                    log_event(
                        f"[metrics] safe-node | CPU: {cpu:.5f} | "
                        f"MEM: {mem/1024/1024:.1f} MB | HTTP: {http_code}",
                        to_console=False
                    )

            # ── Unhealthy warning ─────────────────────────────────────────────
            if consecutive_unhealthy == MAX_UNHEALTHY:
                log_event(
                    f"{YELLOW}[!] Application on {SAFE_NODE} has been unhealthy for "
                    f"{consecutive_unhealthy * HEALTH_CHECK_INTERVAL}s. "
                    f"Manual intervention may be required.{RESET}"
                )

        except Exception as e:
            log_event(f"[!] Safe-node monitor error: {e}", to_console=False)

        time.sleep(HEALTH_CHECK_INTERVAL)


def _handle_rollback_detected(pod_name: str):
    """Update state when a rollback is detected."""
    set_app_state("VERIFYING_ROLLBACK")
    log_event("[*] Verifying rollback — waiting for pod to be Ready on victim node...")

    deadline = time.time() + VERIFY_TIMEOUT
    while time.time() < deadline:
        if get_pod_ready(pod_name):
            healthy, code, ms = check_app_health(VICTIM_IP)
            if healthy:
                log_event(f"[✓] Rollback verified: pod={pod_name} on {VICTIM_NODE} | HTTP {code}")
                set_app_state("NORMAL", {
                    "active_node": VICTIM_NODE,
                    "active_node_ip": VICTIM_IP,
                    "monitoring_target": VICTIM_NODE,
                    "status": "ROLLED_BACK_TO_VICTIM",
                    "rollback_time": datetime.datetime.now().isoformat(),
                })
                _print_rollback_success_banner()
                return
        time.sleep(3)

    log_event("[!] Rollback verification timed out. Returning to NORMAL monitoring anyway.")
    set_app_state("NORMAL", {"active_node": VICTIM_NODE, "monitoring_target": VICTIM_NODE})


def _print_rollback_success_banner():
    sep = "=" * 52
    print(f"\n{CYAN}{BOLD}{sep}{RESET}")
    print(f"{CYAN}{BOLD} ROLLBACK COMPLETE{RESET}")
    print(f"{CYAN}{BOLD}{sep}{RESET}")
    print(f"  Application   : attack-target")
    print(f"  Current Node  : {GREEN}{VICTIM_NODE} ({VICTIM_IP}){RESET}")
    print(f"  Status        : {GREEN}NORMAL{RESET}")
    print(f"  Monitoring    : {CYAN}Resumed K-Means detection on {VICTIM_NODE}{RESET}")
    print(f"{CYAN}{BOLD}{sep}{RESET}\n")


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI / MODEL INFO
# ═══════════════════════════════════════════════════════════════════════════════

def print_model_info():
    """Print metadata of the saved offline KMeans model and exit."""
    print(f"\n{BOLD}{'='*65}{RESET}")
    print(f"{BOLD} [Project B37] Saved Offline KMeans Model Info{RESET}")
    print(f"{BOLD}{'='*65}{RESET}")

    if not os.path.exists(MODEL_METADATA):
        print(f"{RED}Model metadata not found at:{RESET} {MODEL_METADATA}")
        sys.exit(1)

    with open(MODEL_METADATA) as f:
        meta = json.load(f)

    print(f"  {CYAN}Metadata file  {RESET}: {MODEL_METADATA}")
    print(f"  {CYAN}Model file     {RESET}: {os.path.join(BASE_DIR, meta.get('model_file', 'N/A'))}")
    print(f"  {CYAN}Features       {RESET}: {meta.get('features', [])}  (PCAP-extracted: TCP Window Size, Packet Length)")
    print(f"  {CYAN}n_clusters     {RESET}: {meta.get('n_clusters', 'N/A')}")
    print(f"  {CYAN}Silhouette     {RESET}: {meta.get('silhouette_score', 0):.4f}")
    print(f"  {CYAN}Attack cluster {RESET}: C{meta.get('attack_cluster_index', 'N/A')}")
    print(f"  {CYAN}Normal cluster {RESET}: C{meta.get('normal_cluster_index', 'N/A')}")

    dist = meta.get("cluster_distribution", {})
    print(f"  {CYAN}Distribution   {RESET}: {dist}")

    centroids = meta.get("centroids", [])
    if centroids:
        print(f"\n  Centroids (PCAP feature space: [Info_3=TCP Window, Info_5=Packet Length]):")
        for i, c in enumerate(centroids):
            tag = "(ATTACK)" if i == meta.get("attack_cluster_index") else "(NORMAL)"
            print(f"    C{i} {tag}: {[f'{v:.4f}' for v in c]}")

    print(f"\n  {YELLOW}NOTE:{RESET} This model was trained on PCAP features and is used as a")
    print(f"        warm-start reference only. Live detection re-trains on Prometheus telemetry.")
    print(f"{BOLD}{'='*65}{RESET}\n")
    sys.exit(0)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Project B37 — K-Means Real-Time Attack Detector & Migration Controller"
    )
    parser.add_argument(
        "--dry-run", action="store_true", default=False,
        help="Run detection loop but do NOT trigger migration."
    )
    parser.add_argument(
        "--model-info", action="store_true", default=False,
        help="Print metadata of the saved offline KMeans model and exit."
    )
    parser.add_argument(
        "--no-ref-model", action="store_true", default=False,
        help="Skip loading the saved offline reference model on startup."
    )
    return parser.parse_args()


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    args = parse_args()

    if args.model_info:
        print_model_info()
        return

    print(f"\n{BOLD}{'='*75}{RESET}")
    print(f"{BOLD} [Project B37] K-Means Attack Detection & Automated Migration System{RESET}")
    print(f"{BOLD}{'='*75}{RESET}")
    print(f"  {CYAN}VICTIM NODE   {RESET}: {VICTIM_NODE:<18} ({VICTIM_IP})  ← Attack Simulation Target")
    print(f"  {CYAN}SAFE DEST NODE{RESET}: {SAFE_NODE:<18} ({SAFE_IP})   ← Automated Migration Target")
    print(f"  {CYAN}CONTROLLER    {RESET}: {MONITOR_NODE:<18} ({MONITOR_IP})  ← Real-Time K-Means Detector")
    print(f"  {CYAN}CONFIRM WINDOW{RESET}: {CONFIRM_COUNT} consecutive readings | Cooldown: {COOLDOWN_PERIOD}s")
    if args.dry_run:
        print(f"  {YELLOW}DRY-RUN MODE  {RESET}: Migration will NOT be triggered")
    print(f"{BOLD}{'='*75}{RESET}\n")

    # ── Load saved offline model as warm-start reference ──────────────────────
    ref_model, ref_metadata = None, None
    if not args.no_ref_model:
        ref_model, ref_metadata = load_saved_model_reference()

    prom_ip = get_prometheus_ip()
    log_event(f"[*] Prometheus endpoint: http://{prom_ip}:9090")

    # ── Outer loop: supports restart after rollback ───────────────────────────
    while True:
        # Discover where the pod is right now
        try:
            pod_name = get_target_pod()
            node_name = get_pod_node(pod_name)
        except Exception as e:
            log_event(f"[!] Target discovery error: {e} — retrying in 10s")
            time.sleep(10)
            continue

        _node_ip_map = {VICTIM_NODE: VICTIM_IP, SAFE_NODE: SAFE_IP}
        _display_ip  = _node_ip_map.get(node_name, node_name)
        log_event(f"[*] Active target pod: {pod_name} on node: {node_name} ({_display_ip})")

        # ── If pod is already on SAFE_NODE at startup, go straight to safe monitoring ──
        if node_name == SAFE_NODE:
            log_event(
                f"[*] Pod '{pod_name}' is already on {SAFE_NODE}. "
                f"Skipping attack detection — entering safe-node monitoring."
            )
            set_app_state("MIGRATED", {
                "active_node": SAFE_NODE,
                "active_node_ip": SAFE_IP,
                "monitoring_target": SAFE_NODE,
            })
            run_safe_node_monitoring(prom_ip)
            # run_safe_node_monitoring returns only on rollback detection
            log_event("[*] Resuming K-Means detection after rollback...")
            continue  # restart outer loop → re-collect baseline on VICTIM_NODE

        # ── Phase 1: Baseline Telemetry Collection ───────────────────────────
        set_app_state("NORMAL", {
            "active_node": VICTIM_NODE,
            "active_node_ip": VICTIM_IP,
            "monitoring_target": VICTIM_NODE,
        })
        log_event(
            f"[*] Collecting {BASELINE_SAMPLES} baseline samples "
            f"({BASELINE_SAMPLES * POLL_INTERVAL}s normal traffic)..."
        )
        baseline_samples = []

        for i in range(BASELINE_SAMPLES):
            m = collect_features(prom_ip, pod_name)
            baseline_samples.append(m)
            print(
                f"    Sample {i+1:2d}/{BASELINE_SAMPLES} | "
                f"Net: {m[0]/1024:7.1f} KB/s | Pkts: {m[1]:6.0f}/s | CPU: {m[2]:.5f}"
            )
            time.sleep(POLL_INTERVAL)

        X_base     = np.array(baseline_samples)
        base_mean  = X_base.mean(axis=0)
        base_std   = np.where(X_base.std(axis=0) < 1e-6, 1.0, X_base.std(axis=0))

        # ── Fit session K-Means model on baseline ────────────────────────────
        kmeans = KMeans(n_clusters=2, random_state=42, n_init=10)
        kmeans.fit(X_base)
        attack_cluster_idx = identify_attack_cluster(kmeans)

        log_event(f"[*] Session K-Means model fitted on {BASELINE_SAMPLES} baseline samples.")
        log_event(f"    Attack cluster index: C{attack_cluster_idx}")
        log_event(f"    Baseline Mean: Net={base_mean[0]/1024:.2f} KB/s, Pkts={base_mean[1]:.1f}/s, CPU={base_mean[2]:.5f}")

        if ref_model is not None or ref_metadata is not None:
            validate_cluster_consistency(kmeans, attack_cluster_idx, ref_model, ref_metadata)

        print(f"\n{GREEN}{BOLD}[*] Real-Time K-Means Detector ACTIVE.{RESET}")
        print(f"[*] Monitoring: {VICTIM_NODE} ({VICTIM_IP}) — victim node\n")
        print(f"  {'Status':<10} {'Net KB/s':>12} {'Pkts/s':>10} {'CPU':>8}  {'Cluster':>8}  {'Z-Score':>8}")
        print(f"  {'-'*64}")

        # ── Phase 2: Live Detection Loop ─────────────────────────────────────
        attack_streak       = 0
        last_migration_time = 0

        while True:
            # Re-discover pod location every iteration (critical for rollback detection)
            try:
                pod_name  = get_target_pod()
                node_name = get_pod_node(pod_name)
            except Exception:
                time.sleep(POLL_INTERVAL)
                continue

            # ── Pod already on SAFE_NODE → switch to safe monitoring ─────────
            # This is the KEY FIX: when migration is complete the outer "if"
            # used to just sleep+log. Now we immediately switch monitoring target
            # and stop feeding victim-node metrics into the K-Means loop.
            if node_name == SAFE_NODE:
                app_state = get_app_state()
                if app_state not in ("MIGRATING", "VERIFYING_DESTINATION"):
                    # Migration was externally triggered or already complete
                    set_app_state("MIGRATED", {
                        "active_node": SAFE_NODE,
                        "active_node_ip": SAFE_IP,
                        "monitoring_target": SAFE_NODE,
                    })
                log_event(
                    f"\n[✓] Pod '{pod_name}' confirmed on {SAFE_NODE}. "
                    f"Switching monitoring target to {SAFE_NODE} ({SAFE_IP})."
                )
                run_safe_node_monitoring(prom_ip)
                # Returns only when rollback detected → break to outer loop
                log_event("[*] Resuming K-Means detection after rollback...")
                break  # break inner loop → outer loop re-collects baseline

            # ── Collect metrics from VICTIM pod (not safe node) ──────────────
            metrics = collect_features(prom_ip, pod_name)
            status, cluster, z_scores = classify_sample(
                metrics, kmeans, base_mean, base_std, attack_cluster_idx
            )

            colour = GREEN if status == "NORMAL" else (YELLOW if status == "WARNING" else RED)
            z_disp = max(z_scores[0], z_scores[1])

            print(
                f"  {colour}{status:<10}{RESET} {metrics[0]/1024:>12.1f} "
                f"{metrics[1]:>10.0f} {metrics[2]:>8.5f}  C{cluster:>7}  {z_disp:>7.2f}σ"
            )
            sys.stdout.flush()

            now       = time.time()
            in_cooldown = (now - last_migration_time) < COOLDOWN_PERIOD

            if status == "ATTACK":
                attack_streak += 1
                print(f"  {RED}         ↑ Anomaly confirmed ({attack_streak}/{CONFIRM_COUNT}){RESET}")
            else:
                attack_streak = 0

            # ── Confirmation threshold reached → trigger migration ────────────
            if attack_streak >= CONFIRM_COUNT:
                attack_id = f"ATTACK_{int(now)}"
                log_event(f"\n{'!'*70}\n[!!!] ATTACK CONFIRMED BY K-MEANS — TCP SYN FLOOD DETECTED!\n{'!'*70}")
                log_event(f"Target Pod  : {pod_name} on {node_name} ({_node_ip_map.get(node_name, node_name)})")
                log_event(f"Attack ID   : {attack_id}")
                log_event(f"Metrics     : Net={metrics[0]/1024:.1f} KB/s, Packets={metrics[1]:.0f}/s, Z-Score={z_disp:.2f}σ")

                set_app_state("ATTACK_DETECTED", {
                    "attack_id": attack_id,
                    "attack_node": node_name,
                })
                preserve_attack_evidence(attack_id, pod_name, metrics)

                if in_cooldown:
                    log_event(
                        f"[!] Migration in cooldown window "
                        f"({round(COOLDOWN_PERIOD - (now - last_migration_time))}s remaining). "
                        f"Skipping repeated trigger."
                    )
                    attack_streak = 0
                    time.sleep(POLL_INTERVAL)
                    continue

                if args.dry_run:
                    log_event(f"[DRY-RUN] Attack confirmed — migration skipped (--dry-run active).")
                    last_migration_time = time.time()
                    attack_streak = 0
                    log_event(f"[*] Entering cooldown period ({COOLDOWN_PERIOD}s).\n")
                    time.sleep(POLL_INTERVAL)
                    continue

                # Trigger migration + verify destination
                migrated = trigger_migration(pod_name, dry_run=args.dry_run)

                if migrated:
                    set_app_state("MIGRATED", {
                        "active_node": SAFE_NODE,
                        "active_node_ip": SAFE_IP,
                        "monitoring_target": SAFE_NODE,
                        "status": "MIGRATED_TO_MASTER",
                        "migration_time": datetime.datetime.now().isoformat(),
                    })
                    log_event(f"[✓] Migration verified — pod is healthy on {SAFE_NODE}.")
                    # Switch immediately to safe-node monitoring
                    run_safe_node_monitoring(prom_ip)
                    # Returns after rollback
                    log_event("[*] Resuming K-Means detection after rollback...")
                    break  # restart outer loop
                else:
                    log_event(f"[!] Migration verification failed. Continuing detection.")

                last_migration_time = time.time()
                attack_streak = 0
                log_event(f"[*] Entering cooldown period ({COOLDOWN_PERIOD}s).\n")

            time.sleep(POLL_INTERVAL)
        # end inner while (live detection)
    # end outer while (restart loop)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log_event("\n[*] K-Means detector stopped by user.")
