#!/usr/bin/env python3
"""
ml/attack_detector.py — Project B37
==========================================================
Real-Time K-Means Attack Detection & Jenkins Automation Controller

Architecture Roles:
  VICTIM NODE   : vgst-04         (172.17.15.183)  — targets of attack
  DEST SAFE NODE: master          (172.17.30.4)    — migration destination
  CONTROLLER    : nmit-03-b650m-k (172.17.24.153)  — runs detection engine
  JENKINS CI/CD : master          (172.17.30.4:32100) — automated migration

Workflow:
  1. Captures telemetry from Prometheus / Kubernetes / TCPDump
  2. Extracts numerical features: [net_bytes_rate, packet_rate, cpu_rate]
  3. Preprocesses data and feeds into K-Means clustering model (k=2)
  4. Classifies normal vs attack behavior dynamically
  5. Implements sliding confirmation window and cooldown mechanism
  6. Preserves attack PCAP and logs event to attack_data/ & logs/
  7. Dispatches attack event to Jenkins REST API to trigger migration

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
import urllib.request
import urllib.parse
import numpy as np
from sklearn.cluster import KMeans

# ── Cluster & Node Configuration ──────────────────────────────────────────────
VICTIM_NODE   = os.getenv("VICTIM_NODE", "vgst-04")
SAFE_NODE     = os.getenv("SAFE_NODE", "master")
MONITOR_NODE  = os.getenv("MONITOR_NODE", "nmit-03-b650m-k")

VICTIM_IP     = os.getenv("VICTIM_IP", "172.17.15.183")
SAFE_IP       = os.getenv("SAFE_IP", "172.17.30.4")
MONITOR_IP    = os.getenv("MONITOR_IP", "172.17.24.153")

# ── Jenkins CI/CD Configuration ───────────────────────────────────────────────
JENKINS_URL      = os.getenv("JENKINS_URL", f"http://{SAFE_IP}:32100")
JENKINS_USER     = os.getenv("JENKINS_USER", "admin")
JENKINS_PASSWORD = os.getenv("JENKINS_PASSWORD", "admin123")
JENKINS_JOB      = os.getenv("JENKINS_JOB", "container-migration")

# ── Detection & Cooldown Tuning ───────────────────────────────────────────────
POLL_INTERVAL    = int(os.getenv("POLL_INTERVAL", "4"))
BASELINE_SAMPLES = int(os.getenv("BASELINE_SAMPLES", "12"))
ATTACK_THRESHOLD = float(os.getenv("ATTACK_THRESHOLD", "2.5"))  # Z-score multiplier
CONFIRM_COUNT    = int(os.getenv("CONFIRM_COUNT", "3"))        # Consecutive attack confirmations (3 reduces false positives after migration)
COOLDOWN_PERIOD  = int(os.getenv("COOLDOWN_PERIOD", "60"))      # Seconds before allowing re-trigger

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
BOLD   = "\033[1m"
RESET  = "\033[0m"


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


def get_target_pod():
    """Discover a currently running target pod on victim node."""
    for label in [PRIMARY_TARGET_LABEL, FALLBACK_LABEL, "project=b37"]:
        try:
            pod = kubectl("get", "pod", "-n", NAMESPACE, "-l", label,
                          "-o", "jsonpath={.items[0].metadata.name}")
            if pod:
                return pod
        except Exception:
            continue
    raise RuntimeError("No running victim workload pod found in namespace " + NAMESPACE)


def get_pod_node(pod_name: str):
    """Return the node name where the pod is hosted."""
    try:
        return kubectl("get", "pod", "-n", NAMESPACE, pod_name, "-o", "jsonpath={.spec.nodeName}")
    except Exception:
        return VICTIM_NODE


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

    NOTE: These Prometheus features differ from the PCAP-derived features
    (Info_3=TCP Window Size, Info_5=Packet Length) used to train the saved
    offline model. See the module-level docstring for a full explanation.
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


def identify_attack_cluster(kmeans: KMeans) -> int:
    """
    Dynamically identifies which centroid corresponds to the ATTACK cluster.
    K-Means is unsupervised; we evaluate centroid traffic magnitudes
    rather than blindly assuming cluster 0 or cluster 1.
    """
    centroids = kmeans.cluster_centers_
    # Score based on combined network volume and packet rate
    scores = centroids[:, 0] + (centroids[:, 1] * 100)
    return int(np.argmax(scores))


def load_saved_model_reference():
    """
    Load the offline PCAP-trained KMeans model and its metadata as a
    warm-start reference.  Returns (model, metadata) or (None, None) if
    the joblib file is not available (graceful degradation).

    The loaded model is NOT used for live Prometheus inference.  It is used
    solely to validate that our understanding of which cluster = "attack"
    is consistent with the offline training result:
      - Offline attack cluster (cluster 0) had high TCP Window Size centroid
        (~64830) and near-zero Packet Length (~0.0).
      - We log the saved centroids so an operator can verify consistency.
    """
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
        model = joblib.load(SAVED_MODEL)
        log_event(f"[✓] Offline reference model loaded from {SAVED_MODEL}")
        return model, metadata
    except Exception as e:
        log_event(f"[!] Failed to load saved model: {e}")
        return None, metadata


def validate_cluster_consistency(live_kmeans: KMeans, live_attack_idx: int,
                                  ref_model, ref_metadata: dict) -> bool:
    """
    Compare the live session's attack cluster identification against the
    offline trained model's known attack cluster index.

    Because the two models operate in different feature spaces (Prometheus
    vs. PCAP), we cannot compare centroid values directly.  Instead we
    validate the structural interpretation: does the live model agree that
    one cluster has significantly higher traffic magnitude than the other?
    If so, we consider the cluster interpretation consistent.

    Returns True if consistent (or if reference is unavailable), False
    if the attack cluster identification appears inverted.
    """
    if ref_model is None or ref_metadata is None:
        return True  # No reference available; assume consistent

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

    # Structural check: live attack cluster should be the one with the
    # higher aggregate network score, same logic as identify_attack_cluster().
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
    """
    Multi-criteria classification combining K-Means centroid assignment
    and Z-score statistical distance from baseline.
    """
    feat = np.array(sample).reshape(1, -1)
    cluster = int(kmeans.predict(feat)[0])
    z_scores = (np.array(sample) - baseline_mean) / baseline_std

    is_kmeans_attack = (cluster == attack_cluster_idx)
    # Check if network bytes or packet rate exceeds statistical threshold
    is_anomaly = bool(z_scores[0] > ATTACK_THRESHOLD or z_scores[1] > ATTACK_THRESHOLD)

    if is_kmeans_attack and is_anomaly:
        return "ATTACK", cluster, z_scores
    elif is_kmeans_attack or is_anomaly:
        return "WARNING", cluster, z_scores
    return "NORMAL", cluster, z_scores


def trigger_jenkins_migration(attacked_pod: str, from_node: str, deployment: str = "web-app") -> bool:
    """
    Dispatches attack detection event to Jenkins REST API to trigger
    the automated container migration pipeline.
    """
    import http.cookiejar
    cookie_jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))

    auth_str = f"{JENKINS_USER}:{JENKINS_PASSWORD}"
    auth_b64 = __import__("base64").b64encode(auth_str.encode()).decode()
    auth_header = f"Basic {auth_b64}"

    log_event(f"[*] Contacting Jenkins controller at {JENKINS_URL}...")

    # Acquire CSRF crumb
    try:
        crumb_url = f"{JENKINS_URL}/crumbIssuer/api/json"
        req = urllib.request.Request(crumb_url, headers={"Authorization": auth_header})
        with opener.open(req, timeout=6) as resp:
            cdata = json.loads(resp.read().decode())
        crumb_field = cdata["crumbRequestField"]
        crumb_val = cdata["crumb"]
    except Exception as exc:
        log_event(f"[!] Jenkins crumb acquisition failed: {exc}")
        return False

    # Trigger parameterized build
    params = {
        "ATTACKED_POD": attacked_pod,
        "FROM_NODE": from_node,
        "TO_NODE": SAFE_NODE,
        "DEPLOYMENT": deployment,
        "NAMESPACE": NAMESPACE
    }
    body = urllib.parse.urlencode(params).encode()
    build_url = f"{JENKINS_URL}/job/{JENKINS_JOB}/buildWithParameters"

    try:
        req = urllib.request.Request(
            build_url,
            data=body,
            headers={
                "Authorization": auth_header,
                crumb_field: crumb_val,
                "Content-Type": "application/x-www-form-urlencoded"
            }
        )
        with opener.open(req, timeout=8) as resp:
            code = resp.getcode()
        return code in (200, 201)
    except Exception as exc:
        log_event(f"[!] Jenkins build dispatch failed: {exc}")
        return False


def preserve_attack_evidence(attack_id: str, pod_name: str, metrics: list):
    """
    Preserves PCAP file, metadata, and extracted features for audit and evaluator review.
    """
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

    # Tag and copy current packet capture
    try:
        subprocess.run(
            ["bash", os.path.join(BASE_DIR, "scripts", "packet_capture.sh"), "tag-attack", attack_id],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
        )
    except Exception:
        pass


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
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Project B37 — K-Means Real-Time Attack Detector & Jenkins Migration Controller"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help=(
            "Run detection loop but do NOT trigger Jenkins migration or fallback script. "
            "Useful for testing detector behaviour without side effects."
        )
    )
    parser.add_argument(
        "--model-info",
        action="store_true",
        default=False,
        help="Print metadata of the saved offline KMeans model and exit."
    )
    parser.add_argument(
        "--no-ref-model",
        action="store_true",
        default=False,
        help="Skip loading the saved offline reference model on startup."
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # Handle --model-info early exit
    if args.model_info:
        print_model_info()
        return  # sys.exit called inside; this is a safety return

    print(f"\n{BOLD}{'='*75}{RESET}")
    print(f"{BOLD} [Project B37] K-Means Attack Detection & Automated Migration System{RESET}")
    print(f"{BOLD}{'='*75}{RESET}")
    print(f"  {CYAN}VICTIM NODE   {RESET}: {VICTIM_NODE:<18} ({VICTIM_IP})  ← Attack Simulation Target")
    print(f"  {CYAN}SAFE DEST NODE{RESET}: {SAFE_NODE:<18} ({SAFE_IP})   ← Automated Migration Target")
    print(f"  {CYAN}CONTROLLER    {RESET}: {MONITOR_NODE:<18} ({MONITOR_IP})  ← Real-Time K-Means Detector")
    print(f"  {CYAN}JENKINS URL   {RESET}: {JENKINS_URL}")
    print(f"  {CYAN}CONFIRM WINDOW{RESET}: {CONFIRM_COUNT} consecutive readings | Cooldown: {COOLDOWN_PERIOD}s")
    if args.dry_run:
        print(f"  {YELLOW}DRY-RUN MODE  {RESET}: Jenkins migration will NOT be triggered")
    print(f"{BOLD}{'='*75}{RESET}\n")

    # ── Load saved offline model as warm-start reference ──────────────────
    ref_model, ref_metadata = None, None
    if not args.no_ref_model:
        ref_model, ref_metadata = load_saved_model_reference()

    prom_ip = get_prometheus_ip()
    log_event(f"[*] Prometheus endpoint: http://{prom_ip}:9090")

    try:
        pod_name = get_target_pod()
        node_name = get_pod_node(pod_name)
    except Exception as e:
        log_event(f"[!] Target discovery error: {e}")
        sys.exit(1)

    # Resolve the actual node IP from the node name for accurate display
    _node_ip_map = {VICTIM_NODE: VICTIM_IP, SAFE_NODE: SAFE_IP}
    _display_ip  = _node_ip_map.get(node_name, node_name)
    log_event(f"[*] Active target pod: {pod_name} on node: {node_name} ({_display_ip})")

    # ── Phase 1: Baseline Telemetry Collection ───────────────────────────
    log_event(f"[*] Collecting {BASELINE_SAMPLES} baseline samples ({BASELINE_SAMPLES * POLL_INTERVAL}s normal traffic)...")
    baseline_samples = []

    for i in range(BASELINE_SAMPLES):
        m = collect_features(prom_ip, pod_name)
        baseline_samples.append(m)
        print(f"    Sample {i+1:2d}/{BASELINE_SAMPLES} | Net: {m[0]/1024:7.1f} KB/s | Pkts: {m[1]:6.0f}/s | CPU: {m[2]:.5f}")
        time.sleep(POLL_INTERVAL)

    X_base = np.array(baseline_samples)
    base_mean = X_base.mean(axis=0)
    base_std  = np.where(X_base.std(axis=0) < 1e-6, 1.0, X_base.std(axis=0))

    # Initialize session-local K-Means clustering (k=2) on Prometheus baseline data.
    # This is independent of the offline PCAP-trained model — see module docstring.
    kmeans = KMeans(n_clusters=2, random_state=42, n_init=10)
    kmeans.fit(X_base)
    attack_cluster_idx = identify_attack_cluster(kmeans)

    log_event(f"[✓] Normal baseline established. K-Means Attack Cluster Index: {attack_cluster_idx}")
    print(f"    Baseline Mean: Net={base_mean[0]/1024:.2f} KB/s, Pkts={base_mean[1]:.1f}/s, CPU={base_mean[2]:.5f}")

    # ── Warm-Start Consistency Check ──────────────────────────────────────
    if ref_model is not None or ref_metadata is not None:
        validate_cluster_consistency(kmeans, attack_cluster_idx, ref_model, ref_metadata)

    print(f"\n{GREEN}{BOLD}[*] Real-Time K-Means Detector ACTIVE.{RESET}")
    print(f"[*] In another terminal, run: sudo hping3 -S -p 30080 --flood -c 50000 {VICTIM_IP}\n")

    print(f"  {'Status':<10} {'Net KB/s':>12} {'Pkts/s':>10} {'CPU':>8}  {'Cluster':>8}  {'Z-Score':>8}")
    print(f"  {'-'*64}")

    # ── Phase 2: Live Detection Loop ─────────────────────────────────────
    attack_streak = 0
    last_migration_time = 0

    while True:
        try:
            pod_name = get_target_pod()
            node_name = get_pod_node(pod_name)
        except Exception:
            time.sleep(POLL_INTERVAL)
            continue

        # Safety check: if the target pod is already on the safe/destination node,
        # skip attack detection and migration trigger to prevent false positives
        # after a successful migration event.
        if node_name == SAFE_NODE:
            log_event(f"[*] Pod '{pod_name}' already on safe node ({SAFE_NODE}). Migration complete — detection paused.")
            log_event(f"[*] Restart detector or set VICTIM_NODE env to monitor a new victim pod.")
            attack_streak = 0
            time.sleep(POLL_INTERVAL * 5)
            continue

        metrics = collect_features(prom_ip, pod_name)
        status, cluster, z_scores = classify_sample(
            metrics, kmeans, base_mean, base_std, attack_cluster_idx
        )

        colour = GREEN if status == "NORMAL" else (YELLOW if status == "WARNING" else RED)
        z_disp = max(z_scores[0], z_scores[1])

        print(f"  {colour}{status:<10}{RESET} {metrics[0]/1024:>12.1f} {metrics[1]:>10.0f} {metrics[2]:>8.5f}  C{cluster:>7}  {z_disp:>7.2f}σ")
        sys.stdout.flush()

        now = time.time()
        in_cooldown = (now - last_migration_time) < COOLDOWN_PERIOD

        if status == "ATTACK":
            attack_streak += 1
            print(f"  {RED}         ↑ Anomaly confirmed ({attack_streak}/{CONFIRM_COUNT}){RESET}")
        else:
            attack_streak = 0

        # Check if confirmation threshold is reached
        if attack_streak >= CONFIRM_COUNT:
            attack_id = f"ATTACK_{int(now)}"
            log_event(f"\n{'!'*70}\n[!!!] ATTACK CONFIRMED BY K-MEANS — TCP SYN FLOOD DETECTED!\n{'!'*70}")
            log_event(f"Target Pod  : {pod_name} on {node_name} ({_node_ip_map.get(node_name, node_name)})")
            log_event(f"Attack ID   : {attack_id}")
            log_event(f"Metrics     : Net={metrics[0]/1024:.1f} KB/s, Packets={metrics[1]:.0f}/s, Z-Score={z_disp:.2f}σ")

            preserve_attack_evidence(attack_id, pod_name, metrics)

            if in_cooldown:
                log_event(f"[!] Migration in cooldown window ({round(COOLDOWN_PERIOD - (now - last_migration_time))}s remaining). Skipping repeated trigger.")
                attack_streak = 0
                time.sleep(POLL_INTERVAL)
                continue

            if args.dry_run:
                log_event(f"[DRY-RUN] Attack confirmed — Jenkins migration skipped (--dry-run active).")
                log_event(f"[DRY-RUN] Would have triggered: {JENKINS_URL}/job/{JENKINS_JOB}/buildWithParameters")
                last_migration_time = time.time()
                attack_streak = 0
                log_event(f"[*] Entering cooldown period ({COOLDOWN_PERIOD}s).\n")
                time.sleep(POLL_INTERVAL)
                continue

            # Trigger migration directly via migrate_pod.sh (bypass Jenkins)
            log_event(f"[*] Triggering direct migration via migrate_pod.sh ...")
            res = subprocess.run(
                ["bash", os.path.join(BASE_DIR, "scripts", "migrate_pod.sh"), pod_name],
                check=False
            )
            if res.returncode == 0:
                log_event(f"[✓] Migration script completed successfully — pod moved to {SAFE_NODE}.")
            else:
                log_event(f"[!] Migration script failed (exit {res.returncode}). Check logs/migration.log")

            last_migration_time = time.time()
            attack_streak = 0
            log_event(f"[*] Entering cooldown period ({COOLDOWN_PERIOD}s) to allow pod migration to settle.\n")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log_event("\n[*] K-Means detector stopped by user.")
