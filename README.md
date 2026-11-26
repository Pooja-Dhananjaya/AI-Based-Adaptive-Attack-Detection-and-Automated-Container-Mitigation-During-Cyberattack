# Project B37 — AI-Based Attack Detection & Automated Container Migration

[![Kubernetes](https://img.shields.io/badge/Kubernetes-MicroK8s-326CE5?logo=kubernetes)](https://microk8s.io/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python)](https://www.python.org/)
[![Jenkins](https://img.shields.io/badge/CI%2FCD-Jenkins-D24939?logo=jenkins)](https://www.jenkins.io/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Scikit--Learn-F7931E?logo=scikitlearn)](https://scikit-learn.org/)
[![Grafana](https://img.shields.io/badge/Monitoring-Grafana-F46800?logo=grafana)](https://grafana.com/)
[![hping3](https://img.shields.io/badge/Attack-hping3%20SYN%20Flood-red)](https://www.hping.org/)

---

## Table of Contents

1. [Project Introduction](#1-project-introduction)
2. [Project Objectives](#2-project-objectives)
3. [System Architecture](#3-system-architecture)
4. [Three-Node Kubernetes Configuration](#4-three-node-kubernetes-configuration)
5. [Hardware and Software Requirements](#5-hardware-and-software-requirements)
6. [Project Directory Structure](#6-project-directory-structure)
7. [Installation Prerequisites](#7-installation-prerequisites)
8. [Kubernetes Cluster Verification](#8-kubernetes-cluster-verification)
9. [Grafana and Prometheus Configuration](#9-grafana-and-prometheus-configuration)
10. [Jenkins Configuration](#10-jenkins-configuration)
11. [Application Container Deployment](#11-application-container-deployment)
12. [Starting Continuous Workloads](#12-starting-continuous-workloads)
13. [Starting TCPDump Collection](#13-starting-tcpdump-collection)
14. [Starting the K-Means Detection Module](#14-starting-the-k-means-detection-module)
15. [Launching Attack Simulation](#15-launching-attack-simulation)
16. [Understanding Attack Detection](#16-understanding-attack-detection)
17. [Automated Jenkins Execution](#17-automated-jenkins-execution)
18. [Container Migration](#18-container-migration)
19. [Viewing Migrated Containers](#19-viewing-migrated-containers)
20. [Viewing Transferred Files](#20-viewing-transferred-files)
21. [Viewing Grafana Metrics](#21-viewing-grafana-metrics)
22. [Viewing Jenkins Pipeline Execution](#22-viewing-jenkins-pipeline-execution)
23. [Manual Rollback](#23-manual-rollback)
24. [Keeping Containers on the Master](#24-keeping-containers-on-the-master)
25. [Troubleshooting](#25-troubleshooting)
26. [Complete Demonstration Procedure](#26-complete-demonstration-procedure)

---

## 1. Project Introduction

**Project B37** implements a complete, cloud-native automated security response pipeline on a real three-node MicroK8s Kubernetes cluster. The system demonstrates a full end-to-end workflow:

> **Attack on Victim Node → Grafana/Prometheus Monitoring → TCPDump Data Collection → K-Means Attack Detection → Jenkins Automation → Container Migration to Master → Continuous Application Execution → Manual Rollback or Permanent Migration**

The core research contribution is the integration of an unsupervised **K-Means clustering** ML model with a **Jenkins CI/CD** pipeline to implement **Moving Target Defense (MTD)** — automatically relocating victim containers to a safe node upon confirmed attack detection, without requiring human intervention.

---

## 2. Project Objectives

| # | Objective |
|---|-----------|
| 1 | Deploy four independent application containers on the victim worker node |
| 2 | Generate realistic continuous application workloads and network traffic |
| 3 | Capture live network traffic using TCPDump in PCAP format |
| 4 | Monitor CPU, memory, network, and packet metrics using Prometheus + Grafana |
| 5 | Train and deploy a K-Means clustering model for real-time attack detection |
| 6 | Detect TCP SYN flood and application-layer attacks using unsupervised ML |
| 7 | Automatically trigger a Jenkins CI/CD pipeline upon attack confirmation |
| 8 | Migrate all victim containers to the master node with state preservation |
| 9 | Verify migrated containers are healthy and applications remain functional |
| 10 | Provide full manual control: keep containers on master or roll back to victim |

---

## 3. System Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                   PROJECT B37 — COMPLETE PIPELINE                      │
└────────────────────────────────────────────────────────────────────────┘

PHASE 1: NORMAL OPERATION
  ┌─────────────────────┐       ┌──────────────────────┐
  │   vgst-04           │       │   nmit-03-b650m-k     │
  │   172.17.15.183     │       │   172.17.24.153       │
  │   VICTIM NODE       │       │   DETECTOR NODE       │
  │                     │       │                       │
  │  ┌──────────────┐   │       │  attack_detector.py   │
  │  │  web-app     │   │◄──────│  (K-Means, Z-Score)   │
  │  │  bkgd-worker │   │       │  polls Prometheus     │
  │  │  data-proc   │   │       │  every 4 seconds      │
  │  │  monitor-app │   │       └──────────────────────┘
  │  └──────────────┘   │
  └─────────────────────┘

PHASE 2: ATTACK SIMULATION
  [ATTACKER] ──── hping3 -S --flood -p 30080 ────► vgst-04:30080
                  (TCP SYN Flood, 50000 packets)

PHASE 3: DETECTION (runs on nmit-03-b650m-k)
  Prometheus ◄── scrapes pod CPU, memory, network every 15s
  tcpdump    ──► attack_data/pcaps/capture_YYYYMMDD.pcap

  attack_detector.py:
    ├─ Collect baseline (12 samples × 4s = 48s normal traffic)
    ├─ Fit K-Means(k=2) on 3 features [net_bytes_rate, pkt_rate, cpu_rate]
    ├─ Identify attack cluster dynamically (highest network centroid)
    ├─ Live loop: classify each sample, compute Z-score
    ├─ 2 consecutive ATTACK readings → CONFIRMED
    └─ Dispatch to Jenkins REST API → trigger migration pipeline

PHASE 4: AUTOMATED MIGRATION (Jenkins on master 172.17.30.4:32100)
  Jenkins pipeline (10 stages):
    Stage 1: Receive Attack Detection Event
    Stage 2: Validate Attack Information
    Stage 3: Identify Affected Pods
    Stage 4: Verify Destination Node
    Stage 5: Prepare Application State (checkpoint + cordon)
    Stage 6: Execute Migration (patch nodeSelector → master)
    Stage 7: Verify Destination Pods (rollout status)
    Stage 8: Verify Application Health
    Stage 9: Record Migration Information
    Stage 10: Send Completion Notification

PHASE 5: MANUAL CONTROL
  ./scripts/migration_control.sh stay      → Keep on master permanently
  ./scripts/migration_control.sh rollback  → Return to vgst-04
  ./scripts/migration_control.sh status    → View current locations
  ./scripts/migration_control.sh history   → Audit log
  ./scripts/demo_reset.sh                  → Reset for next demo
```

---

## 4. Three-Node Kubernetes Configuration

| Hostname | IP Address | Role | Responsibilities |
|----------|-----------|------|-----------------|
| `master` | `172.17.30.4` | Kubernetes Master · Jenkins Host · **Safe Migration Destination** | API Server, DNS, Scheduler, Jenkins CI/CD, Grafana, Container Registry, Migration target |
| `nmit-03-b650m-k` | `172.17.24.153` | Worker Node B · **K-Means Detector** | Runs `attack_detector.py`, hosts Grafana dashboard, monitors victim |
| `vgst-04` | `172.17.15.183` | Worker Node C · **VICTIM NODE** | Hosts application containers (web-app, background-worker, data-processor, monitoring-app), attack target |

### Service Endpoints

| Service | URL | Credentials |
|---------|-----|-------------|
| **Jenkins CI/CD** | http://172.17.30.4:32100 | admin / `$JENKINS_PASSWORD` |
| **Grafana Dashboard** | http://172.17.24.153:32300 | admin / prom-operator |
| **Prometheus** | Cluster-internal (auto-discovered) | — |
| **web-app NodePort** | http://172.17.15.183:30081 | — |
| **monitoring-app NodePort** | http://172.17.15.183:30083 | — |
| **attack-target NodePort** | http://172.17.15.183:30080 | — (hping3 attack target) |
| **Container Registry** | http://localhost:32000 | — |

> [!IMPORTANT]
> Run `microk8s kubectl get nodes -o wide` to verify that node hostnames and IP addresses match the values above. If your cluster has different hostnames, update the env vars in `ml/attack_detector.py` accordingly.

---

## 5. Hardware and Software Requirements

### Hardware (per node minimum)
| Resource | Requirement |
|---------|------------|
| CPU | 4 cores |
| RAM | 8 GB |
| Disk | 40 GB |
| Network | Gigabit Ethernet, same LAN/VLAN |

### Software
| Component | Version | Purpose |
|-----------|---------|---------|
| Ubuntu Server | 20.04+ LTS | Operating system |
| MicroK8s | v1.28+ | Kubernetes distribution |
| Python | 3.10+ | ML detector, workload scripts |
| scikit-learn | 1.5+ | K-Means clustering |
| numpy | 1.24+ | Numerical operations |
| joblib | 1.3+ | Model serialization |
| Jenkins | LTS (via K8s) | CI/CD automation |
| Grafana | (MicroK8s observability) | Dashboards |
| Prometheus | (MicroK8s observability) | Metrics collection |
| hping3 | — | SYN flood attack simulation |
| tcpdump | — | Network packet capture |
| Docker | — | Container image build |

---

## 6. Project Directory Structure

```
MTG/
├── Makefile                            # All project commands (make help)
├── README.md                           # This file
│
├── app/                                # Application container source code
│   ├── v1_original/                    # Original bucketlist app (Flask)
│   │   ├── Dockerfile
│   │   ├── hello.py
│   │   └── requirements.txt
│   ├── v2_hardened/                    # Rate-limited, hardened version
│   │   ├── Dockerfile
│   │   └── hello.py
│   └── workloads/                      # Four continuous workload apps
│       ├── Dockerfile                  # Unified image (python:3.11-slim)
│       ├── workload_runner.py          # Dispatcher (reads WORKLOAD_TYPE env)
│       ├── web_app.py                  # Workload 1: HTTP web app + /healthz
│       ├── background_worker.py        # Workload 2: Hashing batch worker
│       ├── data_processor.py           # Workload 3: Streaming data processor
│       └── monitoring_app.py           # Workload 4: Health checker + metrics
│
├── attacks/                            # Attack simulation tools
│   ├── attack_simulator.py             # Python: HTTP flood, slowloris, tcp-flood
│   ├── hping3_syn_flood.sh             # hping3 TCP SYN flood
│   ├── long_running_task.py            # Background load generator
│   └── packet_capture.sh              # Victim-side tcpdump helper
│
├── k8s/                                # Kubernetes manifests
│   ├── apps/
│   │   ├── workloads.yaml              # 4 application deployments + services
│   │   └── attack-target.yaml          # Dedicated attack target on port 30080
│   ├── base/
│   │   ├── deployment.yaml             # Original bucketlist deployment
│   │   ├── pvc.yaml                    # PersistentVolumeClaim
│   │   └── service.yaml
│   ├── jenkins/
│   │   ├── 00-namespace.yaml           # jenkins namespace
│   │   ├── 01-rbac.yaml                # ClusterRole for kubectl access
│   │   ├── 02-configmap.yaml           # Groovy init scripts (admin user, job)
│   │   ├── 03-deployment.yaml          # Jenkins pod on master node
│   │   ├── 04-service.yaml             # NodePort 32100
│   │   └── Jenkinsfile                 # 10-stage migration pipeline
│   └── security/
│       ├── network-policy.yaml
│       └── istio-rate-limit.yaml
│
├── ml/                                 # Machine Learning detection pipeline
│   ├── attack_detector.py              # Main: real-time K-Means detector (run this)
│   ├── train_kmeans.py                 # Offline: train K-Means on PCAP CSV
│   ├── train_dbscan.py                 # Offline: train DBSCAN
│   ├── pipeline.py                     # Offline: compare K-Means vs DBSCAN
│   ├── pcap_to_csv.py                  # Convert PCAP → CSV feature matrix
│   ├── generate_sample_dataset.py      # Generate synthetic training data
│   ├── requirements.txt
│   └── data/
│       ├── trimed_set.csv              # Training dataset (171 packets)
│       ├── trimed_set_live.csv         # Live-capture dataset
│       ├── demo_traffic.csv            # Demo dataset
│       └── outputs/
│           ├── kmeans_model.joblib     # Saved K-Means model (k=2, sil=0.986)
│           ├── imputer.joblib          # Saved SimpleImputer
│           ├── model_metadata.json     # Features, centroids, cluster indices
│           ├── cluster_kmeans.png      # K-Means PCA visualization
│           └── cluster_dbscan.png      # DBSCAN PCA visualization
│
├── scripts/                            # Operational scripts
│   ├── migration_control.sh            # Manual migration control (stay/rollback/status/history/reset)
│   ├── migrate_pod.sh                  # Direct pod migration (fallback)
│   ├── trigger_jenkins_migration.sh    # REST API trigger to Jenkins
│   ├── packet_capture.sh              # TCPDump capture management (master-side)
│   ├── metrics_exporter.py            # Custom Prometheus metrics exporter
│   ├── update_grafana_dashboard.py    # Push B37 dashboard to Grafana
│   ├── demo_reset.sh                  # Full demo environment reset
│   ├── build_workload_image.sh         # Build & push container image
│   ├── setup_cluster.sh               # MicroK8s cluster setup
│   └── setup_observability.sh         # Enable Prometheus + Grafana
│
├── attack_data/                        # Captured attack evidence
│   ├── pcaps/                          # Raw PCAP captures (rotating)
│   ├── normal/                         # Baseline (normal traffic) PCAPs
│   ├── detected_attacks/               # PCAPs tagged at detection time
│   ├── processed_data/                 # CSV feature matrices from PCAPs
│   └── migration_logs/                 # Per-migration event records
│
├── migration_data/                     # Migration state and checkpoints
│   ├── checkpoints/                    # App state snapshots before migration
│   ├── transferred_files/              # Files copied from victim pods
│   └── migration_history/
│       ├── migration_state.json        # Current migration status
│       └── history.log                 # Complete migration audit log
│
└── logs/
    ├── detection.log                   # K-Means detection events
    ├── migration.log                   # Migration start/complete records
    ├── rollback.log                    # Rollback events
    └── jenkins.log                     # Jenkins trigger log
```

---

## 7. Installation Prerequisites

### On All Three Nodes

```bash
# Install MicroK8s
sudo snap install microk8s --classic --channel=1.28/stable
sudo usermod -aG microk8s $USER
sudo chown -f -R $USER ~/.kube
newgrp microk8s   # or log out and back in

# Verify installation
microk8s status --wait-ready
```

### On the Master Node (172.17.30.4)

```bash
# Enable required add-ons
microk8s enable dns storage registry
microk8s enable observability    # Prometheus + Grafana

# Verify add-ons
microk8s status
```

### On the Detector Node (nmit-03-b650m-k, 172.17.24.153)

```bash
# Install Python ML dependencies
pip3 install scikit-learn numpy joblib pandas matplotlib

# Or using the requirements file
pip3 install -r /home/team36/MTG/ml/requirements.txt
```

### On the Victim Node (vgst-04, 172.17.15.183)

```bash
# Install tcpdump for packet capture
sudo apt-get update && sudo apt-get install -y tcpdump hping3
```

### Clone Project (all nodes, same path)

```bash
git clone <repo-url> /home/team36/MTG
cd /home/team36/MTG
chmod +x scripts/*.sh attacks/*.sh
```

---

## 8. Kubernetes Cluster Verification

### Verify All Nodes Are Ready

```bash
# From master node or any node with cluster access
microk8s kubectl get nodes -o wide
```

Expected output:
```
NAME               STATUS   ROLES    AGE   VERSION   INTERNAL-IP      
master             Ready    <none>   ...   v1.28.x   172.17.30.4      
nmit-03-b650m-k    Ready    <none>   ...   v1.28.x   172.17.24.153    
vgst-04            Ready    <none>   ...   v1.28.x   172.17.15.183    
```

### Verify All System Pods Are Running

```bash
microk8s kubectl get pods --all-namespaces | grep -v Running | grep -v Completed
# Should return only headers if everything is healthy
```

### Verify Registry

```bash
# Check registry is accessible
curl -s http://localhost:32000/v2/_catalog | python3 -m json.tool
```

### Verify Jenkins Pod

```bash
microk8s kubectl get pods -n jenkins -o wide
# jenkins-XXXXX   1/1   Running   0   ...   master

# Check Jenkins is responding
curl -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/api/json?pretty=true | head -5
```

### Full Health Check

```bash
microk8s status --wait-ready
microk8s kubectl get all --all-namespaces
```

---

## 9. Grafana and Prometheus Configuration

### Access Grafana

**URL:** http://172.17.24.153:32300

| Field | Value |
|-------|-------|
| Username | `admin` |
| Password | `prom-operator` |

If that URL is unavailable, try port-forwarding from the master:
```bash
microk8s kubectl port-forward -n observability \
  svc/kube-prom-stack-grafana 3000:80 --address=0.0.0.0
# Then access: http://172.17.24.153:3000
```

### Discover Actual Grafana NodePort

```bash
microk8s kubectl get svc -n observability | grep grafana
```

### Push the B37 Dashboard to Grafana

```bash
cd /home/team36/MTG
python3 scripts/update_grafana_dashboard.py
```

The dashboard titled **"B37 — Attack Detection, Multi-Container Workload & Migration Monitor"** includes:

| Panel | Metric | Description |
|-------|--------|-------------|
| Master Node Status | `vector(1)` | Static health indicator |
| Victim Node Status | `vector(1)` | Static label showing target IP |
| Node CPU (victim) | `rate(node_cpu_seconds_total[2m])` | Spikes during SYN flood |
| Network RX Rate | `rate(container_network_receive_bytes_total[2m])` | Traffic surge during attack |
| Network TX Rate | `rate(container_network_transmit_bytes_total[2m])` | Response traffic |
| Container CPU | `rate(container_cpu_usage_seconds_total[2m])` | Per-pod CPU usage |
| Pod Status | kube_pod_status_phase | Running/Pending/Failed |
| Last Migration | Static text | Points to `logs/migration.log` |

### Configure Prometheus Scrape (optional custom metrics)

```bash
# Start the custom metrics exporter (exposes attack/migration events)
python3 scripts/metrics_exporter.py &

# Verify metrics endpoint
curl http://172.17.24.153:9100/metrics | grep b37
```

---

## 10. Jenkins Configuration

### Access Jenkins

**URL:** http://172.17.30.4:32100

| Field | Value |
|-------|-------|
| Username | `admin` |
| Password | Set via env var `JENKINS_PASSWORD` (default: `admin123`) |

> [!WARNING]
> Do not hardcode Jenkins credentials in source files. Always use environment variables:
> ```bash
> export JENKINS_USER=admin
> export JENKINS_PASSWORD=admin123
> ```

### Deploy Jenkins to Kubernetes

```bash
cd /home/team36/MTG
microk8s kubectl apply -f k8s/jenkins/00-namespace.yaml
microk8s kubectl apply -f k8s/jenkins/01-rbac.yaml
microk8s kubectl apply -f k8s/jenkins/02-configmap.yaml
microk8s kubectl apply -f k8s/jenkins/03-deployment.yaml
microk8s kubectl apply -f k8s/jenkins/04-service.yaml

# Wait for Jenkins to start (takes 60-90 seconds)
microk8s kubectl rollout status deployment/jenkins -n jenkins --timeout=120s
```

### View Jenkins Logs

```bash
microk8s kubectl logs -n jenkins deployment/jenkins -f
```

### Access Pipeline

1. Open http://172.17.30.4:32100 in a browser
2. Log in with `admin` / `admin123`
3. Click **container-migration** pipeline
4. Click **Build with Parameters** (or it triggers automatically from detector)

### Trigger Migration Manually via Jenkins REST API

```bash
cd /home/team36/MTG
./scripts/trigger_jenkins_migration.sh \
  "" vgst-04 master web-app default TCP_SYN_FLOOD
```

### View Build Console Output

```bash
# Get latest build number
BUILD_NUM=$(curl -s -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/api/json \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['number'])")

# View console log
curl -u admin:${JENKINS_PASSWORD:-admin123} \
  "http://172.17.30.4:32100/job/container-migration/${BUILD_NUM}/consoleText"
```

### Jenkins Pipeline Stages

| Stage | Description |
|-------|-------------|
| 1 | Receive Attack Detection Event (logs attack parameters) |
| 2 | Validate Attack Information (validate FROM_NODE, TO_NODE) |
| 3 | Identify Affected Pods (list pods on victim node) |
| 4 | Verify Destination Node (check master is Ready) |
| 5 | Prepare Application State (checkpoint pods, cordon victim) |
| 6 | Execute Migration (patch nodeSelector → master, rolling restart) |
| 7 | Verify Destination Pods (rollout status, timeout=120s) |
| 8 | Verify Application Health (kubectl get pods -o wide) |
| 9 | Record Migration Information (write migration log) |
| 10 | Send Completion Notification |

---

## 11. Application Container Deployment

### Build the Workload Image

```bash
cd /home/team36/MTG

# Build and push to MicroK8s registry
./scripts/build_workload_image.sh v1

# Verify image is available
curl -s http://localhost:32000/v2/b37-workload/tags/list
```

### Deploy All Four Workloads to the Victim Node

```bash
microk8s kubectl apply -f k8s/apps/workloads.yaml
microk8s kubectl apply -f k8s/apps/attack-target.yaml

# Wait for all to become Ready
microk8s kubectl rollout status deployment/web-app --timeout=60s
microk8s kubectl rollout status deployment/background-worker --timeout=60s
microk8s kubectl rollout status deployment/data-processor --timeout=60s
microk8s kubectl rollout status deployment/monitoring-app --timeout=60s

# Or use the Makefile shortcut:
make deploy-workloads
```

### Verify All Containers Are Running on vgst-04

```bash
microk8s kubectl get pods -o wide -l project=b37
```

Expected output:
```
NAME                              READY   STATUS    NODE      IP
web-app-XXXXX                     1/1     Running   vgst-04   10.1.x.x
background-worker-XXXXX           1/1     Running   vgst-04   10.1.x.x
data-processor-XXXXX              1/1     Running   vgst-04   10.1.x.x
monitoring-app-XXXXX              1/1     Running   vgst-04   10.1.x.x
attack-target-XXXXX               1/1     Running   vgst-04   10.1.x.x
```

### Application Details

| Container | Port | NodePort | Health Endpoint | Description |
|-----------|------|----------|----------------|-------------|
| `web-app` | 80 | 30081 | `/healthz` | HTTP web app serving requests, maintains item list |
| `background-worker` | 8081 | — | `/healthz` | Continuous hashing batch processor with checkpointing |
| `data-processor` | 8082 | — | `/healthz` | Streaming data processor with EMA statistics |
| `monitoring-app` | 8083 | 30083 | `/healthz` | Health checker that probes all other workloads |
| `attack-target` | 80 | 30080 | `/healthz` | **Dedicated attack target for hping3 SYN flood** |

### Verify Application Health

```bash
# Web app (from victim node or master)
curl http://172.17.15.183:30081/healthz

# Monitoring app
curl http://172.17.15.183:30083/healthz

# Attack target
curl http://172.17.15.183:30080/healthz
```

---

## 12. Starting Continuous Workloads

The workloads start **automatically** when the Kubernetes Deployments are created. Each container runs its own continuous loop:

- **web-app**: Serves HTTP requests, auto-generates transactions every 2 seconds, persists state in `/app-storage/web_state.json`
- **background-worker**: Runs SHA-256 hash chain every 2 seconds, saves checkpoint in `/app-storage/task_progress.txt`
- **data-processor**: Processes batches of 50 records every 5 seconds, maintains EMA in `/app-storage/processor_state.json`
- **monitoring-app**: Probes all other workloads every 10 seconds, tracks health in `/app-storage/monitoring_state.json`

### View Live Workload Logs

```bash
# Real-time logs from web-app
microk8s kubectl logs -f deployment/web-app

# Real-time logs from background-worker
microk8s kubectl logs -f deployment/background-worker

# All workloads simultaneously (requires kubetail or stern)
microk8s kubectl logs -f -l project=b37 --max-log-requests=5
```

### Copy State Files from Running Containers

```bash
# Get web-app pod name
WEB_POD=$(microk8s kubectl get pod -l app=web-app \
  -o jsonpath='{.items[0].metadata.name}')

# Copy application state to master
microk8s kubectl cp ${WEB_POD}:/app-storage/. \
  migration_data/checkpoints/web-app-state/

# View state file inside pod
microk8s kubectl exec ${WEB_POD} -- cat /app-storage/web_state.json
```

---

## 13. Starting TCPDump Collection

Run on the **master node** (or the node with network access to victim):

### One-Shot Capture (30 seconds)

```bash
cd /home/team36/MTG
./scripts/packet_capture.sh capture 30 any
# Saves to: attack_data/pcaps/capture_YYYYMMDD_HHMMSS.pcap
```

### Background Rotating Capture

```bash
# Start continuous rotating capture (new PCAP every 60 seconds, keep 5 files)
./scripts/packet_capture.sh start

# Check capture status
./scripts/packet_capture.sh status

# Stop capture
./scripts/packet_capture.sh stop
```

### Tag a PCAP as Attack Evidence

```bash
# After attack detection, tag the latest PCAP with attack ID
./scripts/packet_capture.sh tag-attack ATTACK_$(date +%s)

# Tagged files are saved in: attack_data/detected_attacks/
ls -lah attack_data/detected_attacks/
```

### View Captured PCAP Files

```bash
ls -lah attack_data/pcaps/
ls -lah attack_data/normal/
ls -lah attack_data/detected_attacks/
```

---

## 14. Starting the K-Means Detection Module

> [!IMPORTANT]
> Run this on `nmit-03-b650m-k` (172.17.24.153), which has access to Prometheus and the Kubernetes API.

### View Saved Model Information First

```bash
cd /home/team36/MTG
python3 ml/attack_detector.py --model-info
```

Output shows:
- Features: `Info_3` (TCP Window Size), `Info_5` (Packet Length) — PCAP-trained
- Attack cluster: **C0** (centroid Win≈64830, Len≈0)
- Silhouette score: **0.986** (excellent separation)

> [!NOTE]
> The live detector uses different features from the saved model. The offline model (trained on PCAP data) uses `[Win, Len]`. The live detector uses Prometheus telemetry: `[net_bytes_rate, packet_rate, cpu_rate]`. The live detector re-trains K-Means on each session's baseline to adapt to current network conditions. The saved model is used as a reference for operator validation only.

### Start Real-Time Detection

```bash
cd /home/team36/MTG
python3 ml/attack_detector.py
```

The detector will:
1. Discover Prometheus pod IP automatically
2. Collect **12 baseline samples** (48 seconds of normal traffic)
3. Fit K-Means(k=2) on the baseline
4. Enter live detection loop, printing:
   ```
     Status     Net KB/s    Pkts/s    CPU      Cluster   Z-Score
     ----------------------------------------------------------------
     NORMAL       12.4       245      0.00031   C1         0.42σ
     NORMAL       14.1       251      0.00028   C1         0.38σ
     ATTACK     8842.3     98134      0.00841   C0        14.21σ ← anomaly!
     ATTACK     9103.2    102341      0.01023   C0        15.87σ ← 2/2 CONFIRMED
   ```
5. Trigger Jenkins on 2 consecutive ATTACK confirmations

### Dry-Run Mode (testing without triggering Jenkins)

```bash
python3 ml/attack_detector.py --dry-run
```

### Tuning Detection Sensitivity

```bash
# Environment variable overrides:
export BASELINE_SAMPLES=12   # Number of baseline samples (default: 12)
export ATTACK_THRESHOLD=2.5  # Z-score threshold for ATTACK classification
export CONFIRM_COUNT=2       # Consecutive ATTACK samples needed to confirm
export COOLDOWN_PERIOD=60    # Seconds between migration triggers
export POLL_INTERVAL=4       # Seconds between metric polls

python3 ml/attack_detector.py
```

---

## 15. Launching Attack Simulation

> [!CAUTION]
> Only run attacks against your own lab environment. Never use these commands against external systems.

### Method 1: hping3 TCP SYN Flood (recommended for detection demo)

```bash
# From any node with network access to 172.17.15.183
sudo hping3 -V -c 50000 -d 120 -S -p 30080 --flood -w 10 172.17.15.183

# Or use the project script:
./attacks/hping3_syn_flood.sh 172.17.15.183 30080 50000

# Or via Makefile:
make attack-syn
```

Parameters:
- `-c 50000`: 50,000 packets total
- `-d 120`: 120-byte payload
- `-S`: TCP SYN flag only
- `-p 30080`: target NodePort
- `--flood`: maximum rate (no delays)
- `-w 10`: window size 10 (small — identifies attack traffic)

### Method 2: Python HTTP Flood

```bash
python3 attacks/attack_simulator.py \
  -t http://172.17.15.183:30081 -n 2000 -c 40 --mode http-flood

# Or via Makefile:
make attack-py
```

### Method 3: Mixed Traffic (normal + attack phases, ideal for ML demo)

```bash
python3 attacks/attack_simulator.py \
  -t http://172.17.15.183:30081 --mode mixed

# Or via Makefile:
make attack-mixed
```

### Expected Impact on Metrics

After ~5-10 seconds of hping3 flood:
- **Network RX** on victim pod: 100x+ spike (KB/s → MB/s)
- **Packet rate**: hundreds → tens of thousands packets/sec
- **CPU**: moderate spike from kernel SYN backlog processing
- **Grafana**: visible spike on network panels

---

## 16. Understanding Attack Detection

### K-Means Live Detection Algorithm

```
1. BASELINE PHASE (48 seconds):
   - Collect 12 Prometheus samples [net_bytes_rate, pkt_rate, cpu_rate]
   - Fit KMeans(k=2) on baseline data
   - Dynamically identify attack cluster:
     • Cluster with highest net_bytes_rate centroid = attack cluster
     • Opposite cluster = normal cluster

2. LIVE DETECTION LOOP (continuous):
   For each new sample:
   a. Normalize features using baseline mean/std
   b. Assign sample to nearest K-Means centroid
   c. Compute Z-score: z = (x - baseline_mean) / baseline_std
   d. Classify:
      - NORMAL  : cluster == normal_cluster AND max(z) < 2.5σ
      - WARNING : cluster == attack_cluster  OR  max(z) > 1.5σ  
      - ATTACK  : cluster == attack_cluster  AND max(z) > 2.5σ

3. CONFIRMATION WINDOW:
   - 2 consecutive ATTACK readings → CONFIRMED
   - attack_streak counter resets on any NORMAL reading

4. COOLDOWN MECHANISM:
   - After confirmed attack, 60-second cooldown prevents re-trigger
   - Prevents duplicate Jenkins migration jobs
```

### Model Information

| Parameter | Value |
|-----------|-------|
| Algorithm | K-Means (k=2, random_state=42) |
| Training features | `Info_3` (TCP Win), `Info_5` (Packet Len) — from PCAP |
| Live features | `net_bytes_rate`, `packet_rate`, `cpu_rate` — from Prometheus |
| Silhouette score | **0.986** (trained model on 171 packets) |
| Attack cluster | **C0** (centroid: Win=64830, Len≈0) |
| Normal cluster | **C1** (centroid: Win=475, Len=63737) |
| Confirm threshold | 2 consecutive ATTACK readings |
| Z-score threshold | 2.5σ above baseline |
| Cooldown period | 60 seconds |

---

## 17. Automated Jenkins Execution

When the K-Means detector confirms an attack:

1. The detector calls `trigger_jenkins_migration()` via REST API:
   ```
   POST http://172.17.30.4:32100/job/container-migration/buildWithParameters
   Parameters:
     ATTACKED_POD = <pod-name>
     FROM_NODE    = vgst-04
     TO_NODE      = master
     DEPLOYMENT   = web-app
     NAMESPACE    = default
     ATTACK_TYPE  = TCP_SYN_FLOOD
   ```

2. Jenkins receives the trigger (HTTP 201) and queues the build.

3. The pipeline executes 10 stages (see [Section 10](#10-jenkins-configuration)).

4. Stage 5 cordons `vgst-04` to prevent new pod scheduling there.

5. Stage 6 patches all 5 deployments' `nodeSelector` → `master` and triggers rolling restarts.

6. Stage 7 waits up to 120 seconds for all pods to become `Running` on `master`.

7. Stage 9 writes a migration event record to `/tmp/jenkins-migration-logs/migration_N.log`.

### Fallback: Local Migration Script

If Jenkins is unreachable, the detector automatically runs:
```bash
./scripts/migrate_pod.sh <pod-name>
```

---

## 18. Container Migration

### What Happens During Migration

1. All 5 deployments (`web-app`, `background-worker`, `data-processor`, `monitoring-app`, `attack-target`) have their `nodeSelector` patched from `vgst-04` → `master`
2. Kubernetes scheduler terminates old pods on `vgst-04` and creates replacements on `master`
3. `vgst-04` is cordoned (no new scheduling)
4. Application state files in `/app-storage` are transferred via `kubectl cp` to migration checkpoints
5. New pods on `master` restore state from checkpoints on startup (detected via `migrations_resumed` counter)

> [!NOTE]
> This is **application-level state preservation**, not live memory migration. Each workload reads its state file on startup and continues from the last checkpoint. Brief downtime (pod restart) occurs during the nodeSelector patch + rolling update.

### Monitor Migration in Progress

```bash
# Watch pods migrate in real time
watch -n 2 "microk8s kubectl get pods -o wide -l project=b37"

# Check rollout status
microk8s kubectl rollout status deployment/web-app --timeout=120s
```

### Verify Migration Complete

```bash
# All pods should show NODE=master
microk8s kubectl get pods -o wide -l project=b37

# Check web-app is reachable on master
curl http://172.17.30.4:30081/healthz
```

---

## 19. Viewing Migrated Containers

### Current Status of All Containers

```bash
# Using migration_control.sh (recommended)
./scripts/migration_control.sh status

# Or directly with kubectl
microk8s kubectl get pods -o wide -l project=b37

# Detailed pod info including node and IPs
microk8s kubectl get pods -o wide --all-namespaces | grep -E "(web-app|background-worker|data-processor|monitoring-app)"
```

### View Container Details

```bash
# Get pod names
PODS=$(microk8s kubectl get pods -l project=b37 \
  -o jsonpath='{.items[*].metadata.name}')

# Describe each pod (shows node, events, resource usage)
for pod in $PODS; do
    echo "=== $pod ==="
    microk8s kubectl describe pod $pod | grep -E "Node:|Status:|IP:"
done
```

### View Container IDs

```bash
microk8s kubectl get pods -l project=b37 \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.containerStatuses[0].containerID}{"\n"}{end}'
```

### Verify Application is Accessible from Master

```bash
# web-app should respond on master after migration
curl http://172.17.30.4:30081/healthz
curl http://172.17.30.4:30081/items

# monitoring-app
curl http://172.17.30.4:30083/healthz
```

---

## 20. Viewing Transferred Files

### Migration Checkpoint Files

```bash
ls -lah migration_data/checkpoints/
ls -lah migration_data/transferred_files/
ls -lah migration_data/migration_history/
```

### Migration History Log

```bash
cat logs/migration.log
cat migration_data/migration_history/history.log
```

### Migration State (current status)

```bash
cat migration_data/migration_history/migration_state.json | python3 -m json.tool
```

### Detection Log

```bash
cat logs/detection.log
# Or tail for live feed:
tail -f logs/detection.log
```

### Attack PCAP Files

```bash
ls -lah attack_data/pcaps/
ls -lah attack_data/detected_attacks/
ls -lah attack_data/processed_data/
```

### Copy Files from Running Pods

```bash
# Get current web-app pod name
WEB_POD=$(microk8s kubectl get pod -l app=web-app \
  -o jsonpath='{.items[0].metadata.name}')

# Copy entire app-storage from pod to local
microk8s kubectl cp ${WEB_POD}:/app-storage/. \
  migration_data/transferred_files/web-app-$(date +%Y%m%d_%H%M%S)/

# View files inside pod
microk8s kubectl exec ${WEB_POD} -- ls -la /app-storage/
microk8s kubectl exec ${WEB_POD} -- cat /app-storage/web_state.json
```

### Jenkins Migration Log (from latest build)

```bash
BUILD_NUM=$(curl -s -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/api/json \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['number'])")

curl -u admin:${JENKINS_PASSWORD:-admin123} \
  "http://172.17.30.4:32100/job/container-migration/${BUILD_NUM}/consoleText" \
  | tail -50
```

---

## 21. Viewing Grafana Metrics

### Open Grafana Dashboard

**URL:** http://172.17.24.153:32300

Navigate to: **Dashboards → B37 — Attack Detection, Multi-Container Workload & Migration Monitor**

### Key Panels During Demonstration

| Panel | What to Watch During Attack | Expected Change |
|-------|--------------------------|-----------------|
| **Victim Node CPU** | CPU utilization on vgst-04 | Moderate spike during SYN flood |
| **Network RX Rate** | Bytes received/second | 100x spike (normal traffic → attack) |
| **Network TX Rate** | Bytes sent/second | Spike (SYN-ACK responses) |
| **Pod Network RX** | Per-container receive rate | Shows attack impact |
| **K-Means Status** | Custom metric | NORMAL → ATTACK transition |
| **Pod Status** | Phase for each pod | RUNNING → Terminating → RUNNING (migration) |
| **Migration Events** | From annotation | Shows migration start/end timestamps |

### Discover Prometheus Directly

```bash
PROM_IP=$(microk8s kubectl get pod -n observability \
  -l app.kubernetes.io/name=prometheus \
  -o jsonpath='{.items[0].status.podIP}')

echo "Prometheus at: http://${PROM_IP}:9090"

# Query network rate for victim pod
curl -sg "http://${PROM_IP}:9090/api/v1/query" \
  --data-urlencode "query=rate(container_network_receive_bytes_total[2m])" \
  | python3 -m json.tool | grep -A3 '"vgst-04"' | head -20
```

---

## 22. Viewing Jenkins Pipeline Execution

### Open Jenkins Build Console

1. Open http://172.17.30.4:32100
2. Log in: `admin` / `admin123`
3. Click **container-migration** → **#N (latest build)**
4. Click **Console Output**

### Via Command Line

```bash
# Latest build status
curl -s -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/api/json \
  | python3 -c "
import sys, json
b = json.load(sys.stdin)
print('Build:', b['number'])
print('Status:', b.get('result', 'RUNNING'))
print('Duration:', round(b.get('duration',0)/1000), 'seconds')
print('URL:', b['url'])
"

# Full console output
curl -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/consoleText
```

### View All Build History

```bash
curl -s -u admin:${JENKINS_PASSWORD:-admin123} \
  "http://172.17.30.4:32100/job/container-migration/api/json?tree=builds[number,result,duration,timestamp]" \
  | python3 -m json.tool
```

### Identify Failed Pipeline Stages

If a build fails, check the console for the stage that errored:
```bash
curl -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/consoleText \
  | grep -E "(STAGE|Error|Failed|exit code)"
```

---

## 23. Manual Rollback

### Rollback Containers to vgst-04

```bash
cd /home/team36/MTG
./scripts/migration_control.sh rollback

# Or via Makefile:
make migration-rollback
```

The rollback script will:
1. Verify `vgst-04` is in `Ready` state before proceeding
2. Uncordon `vgst-04`
3. Patch all deployments' `nodeSelector` → `vgst-04`
4. Trigger rolling restarts
5. Wait up to 90 seconds for all pods to become Running on `vgst-04`
6. Log the rollback event to `logs/rollback.log` and `migration_data/migration_history/history.log`
7. Verify containers are healthy after returning

> [!IMPORTANT]
> Rollback only happens when you explicitly run this command. There is no automatic rollback.

### Verify Rollback Complete

```bash
# Pods should be back on vgst-04
microk8s kubectl get pods -o wide -l project=b37

# Check web-app responds on victim node
curl http://172.17.15.183:30081/healthz
```

---

## 24. Keeping Containers on the Master

### Record Decision to Keep on Master

```bash
cd /home/team36/MTG
./scripts/migration_control.sh stay

# Or via Makefile:
make migration-stay
```

This:
1. Writes `migration_state.json` with status `STAY_ON_MASTER`
2. Logs the operator decision
3. Does **not** uncordon or move containers — they remain on `master`

### View Current Status

```bash
./scripts/migration_control.sh status
# Shows: container names, pod names, current node (master), health status

# Or check state file directly:
cat migration_data/migration_history/migration_state.json | python3 -m json.tool
```

### View Full Migration & Rollback History

```bash
./scripts/migration_control.sh history

# Or view the raw log:
cat migration_data/migration_history/history.log
```

---

## 25. Troubleshooting

### Jenkins Trigger Returns HTTP 403

```bash
# CSRF crumb mismatch — fetch a fresh crumb:
CRUMB=$(curl -sc /tmp/cookies -u admin:${JENKINS_PASSWORD:-admin123} \
  "http://172.17.30.4:32100/crumbIssuer/api/json" \
  | python3 -c "import sys,json; c=json.load(sys.stdin); print(c['crumb'])")

curl -b /tmp/cookies -s -o /dev/null -w "%{http_code}" -X POST \
  -u admin:${JENKINS_PASSWORD:-admin123} \
  -H "Jenkins-Crumb:${CRUMB}" \
  "http://172.17.30.4:32100/job/container-migration/build"
```

### Pod Stuck in Pending After Migration

```bash
# Check if victim node is still cordoned
microk8s kubectl get nodes

# Uncordon victim node
microk8s kubectl uncordon vgst-04

# Check pod events
microk8s kubectl describe pod -l app=web-app | tail -20

# Check nodeSelector
microk8s kubectl get deployment web-app \
  -o jsonpath='{.spec.template.spec.nodeSelector}'
```

### Registry Pull Fails on Master Node

```bash
# Check registry ClusterIP
REG_IP=$(microk8s kubectl get svc -n container-registry registry \
  -o jsonpath='{.spec.clusterIP}')

# Fix registry configuration
cat > /var/snap/microk8s/current/args/certs.d/localhost:32000/hosts.toml << EOF
server = "http://${REG_IP}:5000"
[host."http://${REG_IP}:5000"]
  capabilities = ["pull", "resolve"]
EOF
microk8s stop && microk8s start
```

### K-Means Detector: "No Prometheus pod found"

```bash
# Verify Prometheus is running
microk8s kubectl get pods -n observability | grep prometheus

# Check observability add-on
microk8s status | grep observability

# Re-enable if needed
microk8s enable observability
```

### K-Means Never Triggers (no attacks detected)

```bash
# Check detector is running and showing metrics
python3 ml/attack_detector.py 2>&1 | head -30

# Manually test with --dry-run to see classification
python3 ml/attack_detector.py --dry-run

# Adjust thresholds (lower = more sensitive):
export ATTACK_THRESHOLD=1.5
export CONFIRM_COUNT=1
python3 ml/attack_detector.py
```

### Jenkins Pod is Crashlooping

```bash
# Check Jenkins logs
microk8s kubectl logs -n jenkins deployment/jenkins --previous

# Common fix: Jenkins needs more memory
microk8s kubectl patch deployment jenkins -n jenkins --type=merge -p \
  '{"spec":{"template":{"spec":{"containers":[{"name":"jenkins","resources":{"limits":{"memory":"2Gi"}}}]}}}}'
```

### Containers Missing After Migration

```bash
# Check if deployments were updated
microk8s kubectl get deployments -o wide | grep -E "SELECTOR|web-app"

# Force re-deploy
microk8s kubectl rollout restart deployment/web-app
microk8s kubectl rollout status deployment/web-app --timeout=90s
```

### Full Demo Reset (between evaluation runs)

```bash
cd /home/team36/MTG
./scripts/demo_reset.sh

# Or individual steps:
microk8s kubectl uncordon vgst-04
microk8s kubectl uncordon master
make deploy-workloads
```

### View All Logs Together

```bash
# Detection log
tail -f logs/detection.log &

# Migration log
tail -f logs/migration.log &

# Kubernetes events
microk8s kubectl get events -n default --sort-by='.lastTimestamp' -w
```

---

## 26. Complete Demonstration Procedure

Follow these 18 steps in order during your project evaluation:

---

### STEP 1: Verify the Kubernetes Cluster

```bash
microk8s kubectl get nodes -o wide
# Expected: master (Ready), nmit-03-b650m-k (Ready), vgst-04 (Ready)

microk8s kubectl get pods --all-namespaces | grep -v Running
# Expected: only headers (all pods Running)
```

---

### STEP 2: Deploy All Application Containers on the Victim Node

```bash
cd /home/team36/MTG
microk8s kubectl apply -f k8s/apps/workloads.yaml
microk8s kubectl apply -f k8s/apps/attack-target.yaml
```

---

### STEP 3: Verify All Containers Are Running

```bash
microk8s kubectl get pods -o wide -l project=b37
# Expected: 5 pods, all STATUS=Running, all NODE=vgst-04

# Health checks
curl http://172.17.15.183:30081/healthz   # web-app
curl http://172.17.15.183:30080/healthz   # attack-target
```

---

### STEP 4: Start Continuous Application Workloads

```bash
# Workloads are already running (they started in Step 2)
# Show live logs to demonstrate continuous activity:
microk8s kubectl logs -f deployment/web-app &
microk8s kubectl logs -f deployment/background-worker &
```

---

### STEP 5: Open Grafana and Monitor the Victim Node

```
Open in browser: http://172.17.24.153:32300
Login: admin / prom-operator
Navigate to: Dashboards → B37 — Attack Detection, Multi-Container Workload & Migration Monitor
```

```bash
# If dashboard not visible, push it:
python3 scripts/update_grafana_dashboard.py
```

---

### STEP 6: Start TCPDump Collection

```bash
# On master node (captures traffic to/from victim):
./scripts/packet_capture.sh start

# Verify capture is running:
./scripts/packet_capture.sh status
```

---

### STEP 7: Start the K-Means Detection Module on the Master

```bash
# In a new terminal on nmit-03-b650m-k:
cd /home/team36/MTG
python3 ml/attack_detector.py
# Wait 48 seconds for baseline collection (12 samples × 4s)
# You will see the "Real-Time K-Means Detector ACTIVE" message
```

---

### STEP 8: Launch a Controlled Attack Simulation

```bash
# In another terminal (while detector is running):
sudo hping3 -V -c 50000 -d 120 -S -p 30080 --flood -w 10 172.17.15.183

# Or using the project script:
./attacks/hping3_syn_flood.sh 172.17.15.183 30080 50000
```

---

### STEP 9: Observe Abnormal Metrics in Grafana

In Grafana, the **Network RX Rate** panel will show a dramatic spike from normal (~12 KB/s) to attack levels (~8-10 MB/s).

---

### STEP 10: Observe the K-Means Attack Detection Alert

```bash
# In the detector terminal, you will see:
#   ATTACK    8842.3     98134  0.00841    C0    14.21σ
#   ATTACK    9103.2    102341  0.01023    C0    15.87σ
#   !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
#   [!!!] ATTACK CONFIRMED BY K-MEANS — TCP SYN FLOOD DETECTED!
#   Target Pod  : web-app-XXXXX on vgst-04 (172.17.15.183)
#   Attack ID   : ATTACK_1700000000
```

---

### STEP 11: Verify the Attack Event Reaches Jenkins

```bash
# Check Jenkins was triggered (HTTP 201 response in detector output)
# Or check directly:
curl -s -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/api/json \
  | python3 -c "import sys,json; b=json.load(sys.stdin); print('Build:', b['number'], '| Status:', b.get('result','RUNNING'))"
```

---

### STEP 12: Observe Jenkins Executing the Migration Pipeline

```
Open in browser: http://172.17.30.4:32100
Navigate to: container-migration → latest build → Console Output
Watch the 10 stages execute in real time.
```

---

### STEP 13: Verify That Affected Containers Are Now Running on the Master

```bash
microk8s kubectl get pods -o wide -l project=b37
# Expected: all pods showing NODE=master (172.17.30.4)
```

---

### STEP 14: Verify That the Applications Continue Functioning

```bash
# web-app now on master:
curl http://172.17.30.4:30081/healthz

# Check migration resume count (shows state was preserved):
curl http://172.17.30.4:30081/healthz | python3 -m json.tool
# "resumed_count": 1  ← confirms state restoration after migration
```

---

### STEP 15: Show Transferred Files and Migration Logs on the Master

```bash
# Migration state
cat migration_data/migration_history/migration_state.json | python3 -m json.tool

# Detection log
cat logs/detection.log | tail -20

# Attack PCAP evidence
ls -lah attack_data/detected_attacks/

# Jenkins migration log
cat logs/jenkins.log
```

---

### STEP 16: Execute the Manual Rollback Command

```bash
./scripts/migration_control.sh rollback
# Rolls back all containers from master → vgst-04
```

---

### STEP 17: Verify That Containers Return to Their Original Node

```bash
microk8s kubectl get pods -o wide -l project=b37
# Expected: all pods showing NODE=vgst-04 again
```

---

### STEP 18: Demonstrate the Alternative — Keep Containers on the Master

For next demonstration (or run Step 2-13 again, then run):
```bash
./scripts/migration_control.sh stay
# Records decision to keep containers on master permanently

# View current status
./scripts/migration_control.sh status

# View all historical events
./scripts/migration_control.sh history
```

---

## Makefile Quick Reference

```bash
make help                # Show all available commands
```

| Command | Description |
|---------|-------------|
| `make deploy-workloads` | Deploy 4 continuous workloads to victim node |
| `make status` | Display all container locations and health |
| `make capture-packets` | 30-second TCPDump capture |
| `make train-kmeans` | Train K-Means model on PCAP CSV data |
| `make detect-live` | Start real-time K-Means attack detector |
| `make attack-syn` | Launch hping3 TCP SYN flood → 172.17.15.183 |
| `make attack-py` | Launch Python HTTP flood simulator |
| `make attack-mixed` | Mixed traffic (normal + attack phases) |
| `make migrate-jenkins` | Trigger Jenkins migration pipeline manually |
| `make migration-stay` | Option A: Keep containers on master |
| `make migration-rollback` | Option B: Return containers to vgst-04 |
| `make migration-history` | View migration + rollback audit log |
| `make update-grafana` | Push B37 dashboard to Grafana |
| `make generate-sample-data` | Generate synthetic training dataset |
| `make process-pcap` | Convert output.pcap → trimed_set.csv |
| `make train-dbscan` | Train DBSCAN model (comparison) |
| `make run-ml-pipeline` | Full ML pipeline (K-Means + DBSCAN) |

---

> **Project B37** — AI-Based Attack Detection & Automated Container Migration Using Kubernetes, K-Means, Grafana, TCPDump and Jenkins
>
> Team 36 · Academic Security Research Project

---

## 27. Commands to Run on the Victim Node (vgst-04 — 172.17.15.183)

This section lists every command you run **directly on the victim node terminal**.  
Open a terminal on `vgst-04` and execute these in order.

> [!NOTE]
> The project scripts live on the master node at `/home/team36/MTG/`.  
> To run them from the victim node you can either:  
> - SSH to master: `ssh team36@172.17.30.4` then `cd /home/team36/MTG`  
> - Or copy the scripts directory to the victim: `scp -r team36@172.17.30.4:/home/team36/MTG/scripts/ ~/MTG/scripts/`  
> - All `microk8s kubectl` commands work from any node that is part of the cluster.

---

### 27.1 Verify Victim Identity

```bash
# Confirm the hostname of this machine
hostname
# Expected output: vgst-04

# Confirm all assigned IP addresses
hostname -I
# Expected output includes: 172.17.15.183
```

---

### 27.2 Verify Kubernetes Node Membership

```bash
# List all cluster nodes and their IPs
sudo microk8s kubectl get nodes -o wide
```

Expected output:
```
NAME               STATUS   ROLES    AGE   VERSION   INTERNAL-IP
master             Ready    <none>   ...   v1.28.x   172.17.30.4
nmit-03-b650m-k    Ready    <none>   ...   v1.28.x   172.17.24.153
vgst-04            Ready    <none>   ...   v1.28.x   172.17.15.183
```

If `vgst-04` shows `SchedulingDisabled` after a migration, the node was cordoned:
```bash
# Uncordon the victim node to restore scheduling
sudo microk8s kubectl uncordon vgst-04
```

---

### 27.3 View All Kubernetes Pods

```bash
# Show all pods across all namespaces with node placement
sudo microk8s kubectl get pods -A -o wide
```

---

### 27.4 View Pods Scheduled on the Victim Node

```bash
# Filter to show only pods on vgst-04
sudo microk8s kubectl get pods -A -o wide | grep vgst-04
```

**Before migration** — expected output (all B37 pods on vgst-04):
```
default  web-app-XXXXX            1/1   Running   0   ...   10.1.x.x   vgst-04
default  background-worker-XXXXX  1/1   Running   0   ...   10.1.x.x   vgst-04
default  data-processor-XXXXX     1/1   Running   0   ...   10.1.x.x   vgst-04
default  monitoring-app-XXXXX     1/1   Running   0   ...   10.1.x.x   vgst-04
default  attack-target-XXXXX      1/1   Running   0   ...   10.1.x.x   vgst-04
```

**After migration** — this filter returns no B37 pods (they moved to master):
```bash
sudo microk8s kubectl get pods -A -o wide | grep vgst-04
# Returns: (empty — all application pods migrated)
```

---

### 27.5 View Node Resource Utilisation

```bash
# CPU and memory utilisation for the victim node
sudo microk8s kubectl top node vgst-04
```

Expected output:
```
NAME      CPU(cores)   CPU%   MEMORY(bytes)   MEMORY%
vgst-04   125m         3%     1247Mi          15%
```

During a SYN flood attack, CPU% and network I/O will spike significantly.

> [!NOTE]
> If this returns `error: Metrics API not available`, enable the metrics server:
> ```bash
> sudo microk8s enable metrics-server
> sudo microk8s kubectl top node vgst-04   # retry after ~60 seconds
> ```

---

### 27.6 View Pod Resource Usage

```bash
# Show CPU and memory per container across all pods
sudo microk8s kubectl top pods -A --containers
```

Filter to B37 workloads only:
```bash
sudo microk8s kubectl top pods -A --containers | grep -E "NAME|web-app|background-worker|data-processor|monitoring-app"
```

---

### 27.7 View Victim Application Status (Script)

```bash
# From the master (where scripts are stored):
ssh team36@172.17.30.4
cd /home/team36/MTG
./scripts/victim_status.sh
```

This script shows:
- Victim hostname, IP, and Kubernetes status
- All pods on `vgst-04` with IP, status, and readiness
- Per-application detail (web-app, background-worker, data-processor, monitoring-app)
- Live health endpoint responses
- Current migration state

**Watch mode** (refreshes every 5 seconds — useful during attack):
```bash
./scripts/victim_status.sh --watch
```

---

### 27.8 View Victim Application Files (Script)

```bash
# List all applications and their storage locations
./scripts/view_victim_files.sh

# Deep inspect a specific application:
./scripts/view_victim_files.sh web-app
./scripts/view_victim_files.sh background-worker
./scripts/view_victim_files.sh data-processor
./scripts/view_victim_files.sh monitoring-app

# Inspect all applications in sequence:
./scripts/view_victim_files.sh --all

# Copy application state files to migration_data/transferred_files/:
./scripts/view_victim_files.sh --copy web-app
```

What it shows per application:
- Pod name, node, IP, restart count
- `/app` source code listing (`web_app.py`, `background_worker.py`, etc.)
- `/app-storage/` data directory contents
- State file contents (`web_state.json`, `worker_state.json`, etc.)
- Background-worker checkpoint file (`task_progress.txt`)
- Environment variables (`WORKLOAD_TYPE`, `PORT`, `STORAGE_DIR`)
- Live `/healthz` response from inside the container

---

### 27.9 Direct kubectl Commands to Inspect Application Files

```bash
# Step 1: Get the pod name for the application you want to inspect
WEB_POD=$(sudo microk8s kubectl get pod -l app=web-app \
  -o jsonpath='{.items[0].metadata.name}')
echo "Pod: ${WEB_POD}"

WORKER_POD=$(sudo microk8s kubectl get pod -l app=background-worker \
  -o jsonpath='{.items[0].metadata.name}')

PROC_POD=$(sudo microk8s kubectl get pod -l app=data-processor \
  -o jsonpath='{.items[0].metadata.name}')

MON_POD=$(sudo microk8s kubectl get pod -l app=monitoring-app \
  -o jsonpath='{.items[0].metadata.name}')
```

```bash
# List files in the application storage directory
sudo microk8s kubectl exec ${WEB_POD}    -- ls -lah /app-storage/
sudo microk8s kubectl exec ${WORKER_POD} -- ls -lah /app-storage/
sudo microk8s kubectl exec ${PROC_POD}   -- ls -lah /app-storage/
sudo microk8s kubectl exec ${MON_POD}    -- ls -lah /app-storage/
```

```bash
# Read the application state files (JSON)
sudo microk8s kubectl exec ${WEB_POD}    -- cat /app-storage/web_state.json
sudo microk8s kubectl exec ${WORKER_POD} -- cat /app-storage/worker_state.json
sudo microk8s kubectl exec ${PROC_POD}   -- cat /app-storage/processor_state.json
sudo microk8s kubectl exec ${MON_POD}    -- cat /app-storage/monitoring_state.json
```

```bash
# Read the background-worker checkpoint progress (last 20 lines)
sudo microk8s kubectl exec ${WORKER_POD} -- tail -20 /app-storage/task_progress.txt
```

```bash
# List application source code inside the container
sudo microk8s kubectl exec ${WEB_POD} -- ls -lah /app/
```

```bash
# Copy all application storage files from victim pod to master filesystem
sudo microk8s kubectl cp ${WEB_POD}:/app-storage/. \
  /home/team36/MTG/migration_data/transferred_files/web-app-$(date +%Y%m%d_%H%M%S)/

sudo microk8s kubectl cp ${WORKER_POD}:/app-storage/. \
  /home/team36/MTG/migration_data/transferred_files/background-worker-$(date +%Y%m%d_%H%M%S)/
```

```bash
# Get a live health response from inside the container
sudo microk8s kubectl exec ${WEB_POD} -- \
  wget -qO- http://127.0.0.1:80/healthz
```

---

### 27.10 Monitor CPU and Network During Attack

```bash
# Watch victim node metrics live (run on victim terminal)
watch -n 2 "sudo microk8s kubectl top node vgst-04"

# Check network interface statistics on the victim OS directly
watch -n 1 "cat /proc/net/dev | grep -E 'eth|ens'"

# View running processes and CPU
top -b -n 1 | head -20
```

---

### 27.11 Check Attack Traffic Arriving on Victim

```bash
# View active TCP connections (SYN flood shows many SYN_RECV)
ss -ant | grep SYN_RECV | wc -l

# Show packets per second on the network interface
watch -n 1 "cat /proc/net/dev"

# Check kernel TCP SYN backlog
cat /proc/net/netstat | grep -i "syn\|listen"
```

---

### 27.12 Inspect Application Logs on Victim

```bash
# Real-time pod logs
sudo microk8s kubectl logs -f deployment/web-app
sudo microk8s kubectl logs -f deployment/background-worker
sudo microk8s kubectl logs -f deployment/data-processor
sudo microk8s kubectl logs -f deployment/monitoring-app

# Previous container logs (useful after a pod restart)
sudo microk8s kubectl logs --previous deployment/web-app

# All B37 pods simultaneously (last 50 lines each)
for dep in web-app background-worker data-processor monitoring-app; do
  echo "=== ${dep} ==="
  sudo microk8s kubectl logs deployment/${dep} --tail=10 2>/dev/null
done
```

---

### 27.13 Kubernetes Events on Victim

```bash
# See scheduling, migration, and restart events (sorted newest first)
sudo microk8s kubectl get events -n default \
  --sort-by='.lastTimestamp' | tail -20

# Watch events in real time (useful during migration)
sudo microk8s kubectl get events -n default \
  --sort-by='.lastTimestamp' -w
```

---

## 28. Commands to Run on the Master Node (nmit-03-b650m-k — 172.17.30.4)

This section lists every command you run **directly on the master node terminal**.  
Open a terminal on `nmit-03-b650m-k` and execute these in order.

> [!IMPORTANT]
> All project scripts (`scripts/`) and log files (`logs/`) live on the master at `/home/team36/MTG/`.  
> Always `cd /home/team36/MTG` first.

---

### 28.1 Verify Master Identity

```bash
hostname
# Expected: nmit-03-b650m-k

hostname -I
# Expected includes: 172.17.30.4
```

---

### 28.2 View All Kubernetes Nodes

```bash
cd /home/team36/MTG

sudo microk8s kubectl get nodes -o wide
```

| Column | Meaning |
|--------|---------|
| `STATUS` | `Ready` = healthy, `NotReady` = offline |
| `INTERNAL-IP` | The node's cluster IP |
| `CONTAINER-RUNTIME` | `containerd://...` for MicroK8s |

Check if any node is cordoned (migration side-effect):
```bash
sudo microk8s kubectl get nodes | grep -i "schedulingdisabled"
# If vgst-04 appears: sudo microk8s kubectl uncordon vgst-04
```

---

### 28.3 View All Pods Across the Cluster

```bash
# All pods in all namespaces with node placement
sudo microk8s kubectl get pods -A -o wide

# Only B37 application pods
sudo microk8s kubectl get pods -n default -o wide -l project=b37

# Watch pods migrate in real time (run this during Jenkins pipeline execution)
watch -n 2 "sudo microk8s kubectl get pods -n default -o wide -l project=b37"
```

---

### 28.4 View Master Application Status (Script)

```bash
cd /home/team36/MTG
./scripts/master_status.sh
```

This script shows:
- Master node hostname, IP, and Kubernetes status
- **Migration status banner** (MIGRATED / ROLLED BACK / RESET)
- All cluster nodes and their current state
- All pods on the master node
- Per-application location table with MIGRATED / ON VICTIM verdicts
- Health endpoint checks (tries both master and victim NodePorts)
- Node resource usage
- Last 10 migration history entries
- Contents of `migration_data/transferred_files/` and `checkpoints/`

**Watch mode:**
```bash
./scripts/master_status.sh --watch
```

---

### 28.5 View Current Migration Status

```bash
# Full migration control panel
./scripts/migration_control.sh status
```

Expected output **after migration**:
```
APPLICATION       POD NAME                     NODE LOCATION     STATUS     HEALTH
----------------------------------------------------------------------------------------
web-app           web-app-XXXXX                master (DEST)     Running    Healthy (HTTP 200)
background-worker background-worker-XXXXX      master (DEST)     Running    Ready
data-processor    data-processor-XXXXX         master (DEST)     Running    Ready
monitoring-app    monitoring-app-XXXXX         master (DEST)     Running    Healthy (HTTP 200)
```

Expected output **before migration**:
```
APPLICATION       POD NAME                     NODE LOCATION     STATUS     HEALTH
----------------------------------------------------------------------------------------
web-app           web-app-XXXXX                vgst-04 (VICTIM)  Running    Healthy (HTTP 200)
...
```

---

### 28.6 Before/After Migration Comparison (Script)

```bash
./scripts/compare_migration.sh
```

This script shows a side-by-side table:

```
APPLICATION              EXPECTED (BEFORE)       ACTUAL NODE (NOW)       VERDICT
----------------------------------------------------------------------------------------------------
web-app                  vgst-04 (original)      master (Running)        ✓ MIGRATED
background-worker        vgst-04 (original)      master (Running)        ✓ MIGRATED
data-processor           vgst-04 (original)      master (Running)        ✓ MIGRATED
monitoring-app           vgst-04 (original)      master (Running)        ✓ MIGRATED
attack-target            vgst-04 (original)      master (Running)        ✓ MIGRATED
```

**Watch mode** (live refresh during migration):
```bash
./scripts/compare_migration.sh --watch
```

---

### 28.7 View Migrated Application Files (Script)

```bash
# Overview of all migrated data and log files
./scripts/view_migrated_files.sh

# Inspect a specific migrated application's live pod state and collected files
./scripts/view_migrated_files.sh web-app
./scripts/view_migrated_files.sh background-worker
./scripts/view_migrated_files.sh data-processor
./scripts/view_migrated_files.sh monitoring-app

# Show only live pod locations (fastest overview)
./scripts/view_migrated_files.sh --live

# Collect and snapshot state from all currently running pods
./scripts/view_migrated_files.sh --collect
# Saves files to: migration_data/transferred_files/<app>_YYYYMMDD_HHMMSS/
```

---

### 28.8 Inspect Migrated Applications Directly with kubectl

```bash
# After migration, pods run on master — use the same kubectl commands:
WEB_POD=$(sudo microk8s kubectl get pod -l app=web-app \
  -o jsonpath='{.items[0].metadata.name}')

# Confirm it is on the master
sudo microk8s kubectl get pod ${WEB_POD} -o wide
# NODE column should show: master

# Read the state file — migrations_resumed shows how many times it resumed
sudo microk8s kubectl exec ${WEB_POD} -- cat /app-storage/web_state.json
# "migrations_resumed": 1  ← confirms state was preserved and app resumed

# Live health check from inside the migrated pod
sudo microk8s kubectl exec ${WEB_POD} -- \
  wget -qO- http://127.0.0.1:80/healthz

# Confirm the application is accessible via master's NodePort
curl http://172.17.30.4:30081/healthz
```

---

### 28.9 View Transferred PCAP Files

```bash
# List all captured PCAP files
ls -lah attack_data/pcaps/

# List PCAPs tagged at the moment of attack detection
ls -lah attack_data/detected_attacks/

# View attack detection event JSON files
ls -lah attack_data/migration_logs/
cat attack_data/migration_logs/*.json | python3 -m json.tool | head -40

# View processed feature CSVs from PCAP conversion
ls -lah attack_data/processed_data/
```

---

### 28.10 View Application Checkpoints

```bash
# Checkpoints written by Jenkins migration pipeline
ls -lah migration_data/checkpoints/

# Files manually collected from pods
ls -lah migration_data/transferred_files/

# Persistent copies per application
ls -lah migration_data/containers/web-app/
ls -lah migration_data/containers/background-worker/
ls -lah migration_data/containers/data-processor/
ls -lah migration_data/containers/monitoring-app/
```

> [!NOTE]
> All four workloads use `emptyDir` volumes (Kubernetes ephemeral storage).  
> State is **not** stored on the host filesystem — it lives inside the pod.  
> To preserve state across a pod restart:
> 1. Use `kubectl cp <pod>:/app-storage/. <local-dir>/` before killing the pod.
> 2. Jenkins Stage 5 does this automatically for the attacked pod.
> 3. Stage 8 restores the checkpoint into the new pod after scheduling.
>
> Run `./scripts/view_migrated_files.sh --collect` at any time to snapshot all running pods.

---

### 28.11 View All Log Files

```bash
# K-Means attack detection events
cat logs/detection.log
tail -f logs/detection.log          # live tail during detection

# Migration start / complete records
cat logs/migration.log

# Rollback events
cat logs/rollback.log

# Jenkins trigger attempts
cat logs/jenkins.log

# TCPDump daemon log
cat logs/tcpdump.log

# Full audit trail (migration + rollback combined)
cat migration_data/migration_history/history.log

# Current migration state JSON
cat migration_data/migration_history/migration_state.json | python3 -m json.tool
```

> [!NOTE]
> The log file for detection is `logs/detection.log` (not `attack_detection.log`).  
> The file `logs/jenkins.log` records Jenkins trigger HTTP status codes.

---

### 28.12 Check Migration Status — JSON State File

```bash
# Parse the current state cleanly
python3 -c "
import json
d = json.load(open('migration_data/migration_history/migration_state.json'))
print('Status      :', d.get('status'))
print('Active Node :', d.get('active_node'))
print('Victim Node :', d.get('victim_node'))
print('Timestamp   :', d.get('rollback_timestamp') or d.get('confirmed_at') or '—')
"
```

---

### 28.13 Execute Manual Rollback

```bash
# Return all containers from master back to vgst-04
./scripts/migration_control.sh rollback
```

What this does:
1. Checks that `vgst-04` is in `Ready` state
2. Uncordons `vgst-04` if it was cordoned
3. Patches all deployment `nodeSelector` values back to `vgst-04`
4. Triggers a rolling restart
5. Waits up to 90 seconds for all pods to become `Running` on `vgst-04`
6. Logs the rollback event

Verify rollback complete:
```bash
./scripts/compare_migration.sh
# All rows should show "↩ ON VICTIM"

curl http://172.17.15.183:30081/healthz
# web-app should respond from victim IP again
```

---

### 28.14 Keep Containers Permanently on Master

```bash
# Record the decision to keep containers on master
./scripts/migration_control.sh stay
```

Verify:
```bash
cat migration_data/migration_history/migration_state.json | python3 -m json.tool
# "status": "STAY_ON_MASTER"
```

---

### 28.15 View Migration History

```bash
# Full audit log of all migration and rollback events
./scripts/migration_control.sh history

# Or read the raw log directly
cat migration_data/migration_history/history.log
```

---

### 28.16 Application Visibility Before and After Migration

#### BEFORE ATTACK — All applications on victim

```bash
sudo microk8s kubectl get pods -n default -o wide -l project=b37 | \
  awk 'NR==1 || $7=="vgst-04" {print}'
```

Expected: 4–5 rows all showing `vgst-04` in the NODE column.

#### AFTER MIGRATION — All applications on master

```bash
sudo microk8s kubectl get pods -n default -o wide -l project=b37 | \
  awk 'NR==1 || $7=="master" {print}'
```

Expected: 4–5 rows all showing `master` in the NODE column.

#### AFTER ROLLBACK — Back on victim

```bash
sudo microk8s kubectl get pods -n default -o wide -l project=b37 | \
  awk 'NR==1 || $7=="vgst-04" {print}'
```

Expected: same as BEFORE ATTACK.

#### One-command summary (run at any time)

```bash
./scripts/compare_migration.sh
```

---

### 28.17 Jenkins Pipeline Commands

```bash
# Check if Jenkins pod is running on master
sudo microk8s kubectl get pods -n jenkins -o wide

# View Jenkins container logs
sudo microk8s kubectl logs -n jenkins deployment/jenkins --tail=50

# Get the last build result via REST API
curl -s -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/api/json \
  | python3 -c "
import sys,json
b=json.load(sys.stdin)
print('Build   :', b['number'])
print('Status  :', b.get('result','RUNNING'))
print('Duration:', round(b.get('duration',0)/1000), 'seconds')
"

# View full console output of last build
curl -u admin:${JENKINS_PASSWORD:-admin123} \
  http://172.17.30.4:32100/job/container-migration/lastBuild/consoleText

# Manually trigger a migration (skipping the detector)
./scripts/trigger_jenkins_migration.sh \
  "" vgst-04 master web-app default TCP_SYN_FLOOD
```

---

### 28.18 Reset for Next Demonstration Run

```bash
# Full environment reset (use between demo attempts)
./scripts/demo_reset.sh
```

Or manually step by step:
```bash
# 1. Uncordon victim
sudo microk8s kubectl uncordon vgst-04

# 2. Move all apps back to victim
for dep in web-app background-worker data-processor monitoring-app attack-target; do
  sudo microk8s kubectl patch deployment/${dep} --type=merge -p \
    '{"spec":{"template":{"spec":{"nodeSelector":{"kubernetes.io/hostname":"vgst-04"}}}}}'
done

# 3. Rolling restart
for dep in web-app background-worker data-processor monitoring-app attack-target; do
  sudo microk8s kubectl rollout restart deployment/${dep}
done

# 4. Wait for all to be ready
sudo microk8s kubectl rollout status deployment/web-app --timeout=90s
sudo microk8s kubectl rollout status deployment/background-worker --timeout=90s
sudo microk8s kubectl rollout status deployment/data-processor --timeout=90s
sudo microk8s kubectl rollout status deployment/monitoring-app --timeout=90s

# 5. Confirm
./scripts/compare_migration.sh
```

---

### 28.19 Grafana and Prometheus Commands

```bash
# Discover Prometheus pod IP (auto-detected by attack_detector.py)
PROM_IP=$(sudo microk8s kubectl get pod -n observability \
  -l app.kubernetes.io/name=prometheus \
  -o jsonpath='{.items[0].status.podIP}')
echo "Prometheus: http://${PROM_IP}:9090"

# Query live network RX rate for victim pod
curl -sg "http://${PROM_IP}:9090/api/v1/query" \
  --data-urlencode \
  "query=rate(container_network_receive_bytes_total{pod=~'web-app.*'}[2m])" \
  | python3 -c "
import sys,json
r=json.load(sys.stdin)
for res in r['data']['result']:
    m=res['metric']
    v=res['value']
    print(f\"{m.get('pod','?')}: {float(v[1])/1024:.1f} KB/s\")
"

# Push the B37 Grafana dashboard
python3 scripts/update_grafana_dashboard.py

# If Grafana NodePort is unknown, discover it:
sudo microk8s kubectl get svc -n observability | grep grafana
# Open: http://172.17.24.153:32300  (admin / prom-operator)
```

---

> **Project B37** — AI-Based Attack Detection & Automated Container Migration Using Kubernetes, K-Means, Grafana, TCPDump and Jenkins
>
> Team 36 · Academic Security Research Project
