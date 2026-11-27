# TWO_NODE_SETUP_GUIDE.md
# AI-Based Attack Detection & Automated Container Migration
## Two-Node Architecture Setup Guide

> **Project B37** | Updated: 2026-11-27

---

## 1. Architecture Overview

```
┌────────────────────────────────────────────────────────────────────┐
│                   MicroK8s 2-Node Cluster                          │
├──────────────────────────────┬─────────────────────────────────────┤
│      MASTER NODE             │          WORKER NODE                │
│    nmit-03-b650m-k           │            vgst-04                  │
│     172.17.24.153            │          172.17.15.183              │
│                              │                                      │
│  ● Kubernetes control plane  │  ● Kubernetes worker node           │
│  ● AI attack detector        │  ● Victim web app (initially)       │
│  ● Attack launcher (hping3)  │  ● Target of SYN flood attack       │
│  ● Migration destination     │  ● Receives migrated-back pod       │
│  ● Prometheus monitoring     │    during rollback                   │
│  ● Migration scripts         │                                      │
│  ● Rollback controller       │                                      │
└──────────────────────────────┴─────────────────────────────────────┘

Migration flow:  vgst-04 (172.17.15.183) ──attack detected──▶ nmit-03-b650m-k (172.17.24.153)
Rollback flow:   nmit-03-b650m-k (172.17.24.153) ──rollback──▶ vgst-04 (172.17.15.183)
```

---

## 2. Prerequisites

### On Master Node (`nmit-03-b650m-k`, 172.17.24.153)
```bash
# MicroK8s must be installed and running
microk8s status --wait-ready

# Required packages
sudo apt-get install -y hping3 tcpdump python3 python3-pip curl

# Python dependencies
cd /home/team36/MTG
pip3 install -r ml/requirements.txt
```

### On Worker Node (`vgst-04`, 172.17.15.183)
```bash
# MicroK8s worker
microk8s status

# Ensure UFW allows Kubernetes traffic
sudo ufw allow from 172.17.24.153 comment "k8s master"
sudo ufw allow 4789/udp         comment "Calico VXLAN"
sudo ufw allow 10250/tcp        comment "kubelet API"
sudo ufw allow 30000:32767/tcp  comment "k8s NodePort"
sudo ufw allow 16443/tcp        comment "MicroK8s API"
sudo ufw allow from 10.1.0.0/16    comment "pod CIDR"
sudo ufw allow from 10.152.183.0/24 comment "service CIDR"
sudo ufw reload
```

### On Master Node — UFW rules
```bash
sudo ufw allow from 172.17.15.183 comment "k8s vgst-04 worker"
sudo ufw allow 4789/udp           comment "Calico VXLAN"
sudo ufw allow 10250/tcp          comment "kubelet API"
sudo ufw allow 30000:32767/tcp    comment "k8s NodePort"
sudo ufw allow 16443/tcp          comment "MicroK8s API"
sudo ufw allow from 10.1.0.0/16   comment "pod CIDR"
sudo ufw allow from 10.152.183.0/24 comment "service CIDR"
sudo ufw reload
```

---

## 3. Cluster Setup

### Verify Both Nodes Are Ready

```bash
# From master node (nmit-03-b650m-k):
microk8s kubectl get nodes -o wide
```

**Expected output:**
```
NAME              STATUS   ROLES    AGE   VERSION   INTERNAL-IP
nmit-03-b650m-k   Ready    worker   ...   v1.35.6   172.17.24.153
vgst-04           Ready    worker   ...   v1.35.6   172.17.15.183
```

> If `vgst-04` is not joined: on the master run `microk8s add-node`, then on vgst-04 run the printed `microk8s join ...` command.

---

## 4. Deploy the Victim Web Application

```bash
cd /home/team36/MTG

# Deploy to vgst-04 (victim/worker node)
microk8s kubectl apply -f k8s/apps/attack-target.yaml

# Wait for pod to be ready
microk8s kubectl rollout status deployment/attack-target --timeout=120s

# Verify: pod must be on vgst-04
microk8s kubectl get pods -l app=attack-target -o wide
```

**Expected:**
```
NAME                           READY   STATUS    NODE
attack-target-xxxxxxxx-xxxxx   1/1     Running   vgst-04  ✅
```

**Test the web app:**
```bash
curl http://172.17.15.183:30080/healthz
# Expected: {"status": "ok", ...}  HTTP 200
```

---

## 5. Run Attack Simulation

> Run these from the **master node** (`nmit-03-b650m-k`, 172.17.24.153)

### DDoS — TCP SYN Flood
```bash
cd /home/team36/MTG

# Launch hping3 SYN flood against victim node's web app
sudo hping3 -V -c 50000 -d 120 -S -p 30080 --flood -w 10 172.17.15.183

# Or use the project script:
./attacks/hping3_syn_flood.sh 172.17.15.183 30080 50000
```

### Packet Capture (run in parallel with attack)
```bash
# In a separate terminal on master:
./scripts/packet_capture.sh capture 30 any
```

---

## 6. AI Detection — Start the Real-Time Detector

> Run from **master node** (`nmit-03-b650m-k`)

```bash
cd /home/team36/MTG

# Start the K-Means real-time detector (auto-migrates on attack confirmation)
python3 ml/attack_detector.py

# Dry run (detect but do NOT trigger migration):
python3 ml/attack_detector.py --dry-run

# With verbose output:
python3 ml/attack_detector.py --verbose
```

**What happens automatically:**
1. Detector collects Prometheus metrics for 12 baseline samples (~48s)
2. Trains a fresh K-Means(k=2) model on the baseline
3. Enters live detection loop (polls every 4 seconds)
4. When 3 consecutive anomaly samples are detected → migration triggered
5. Calls `scripts/migrate_pod.sh` → pod moves to `nmit-03-b650m-k`

---

## 7. Monitor Status

```bash
cd /home/team36/MTG

# Overall cluster + pod + migration status
./scripts/migration_control.sh status

# Master node status (shows pods on nmit-03)
./scripts/master_status.sh

# Victim node status
./scripts/victim_status.sh

# Watch pods live
watch -n 2 microk8s kubectl get pods -o wide
```

---

## 8. Trigger Migration Manually

```bash
cd /home/team36/MTG

# Option A: Use migration_control.sh
./scripts/migration_control.sh migrate

# Option B: Use migrate_pod.sh directly
POD=$(microk8s kubectl get pod -l app=attack-target -o jsonpath='{.items[0].metadata.name}')
bash scripts/migrate_pod.sh "$POD"
```

**What happens:**
1. Cordons `vgst-04` (no new pods will schedule there)
2. Patches `nodeSelector` → `nmit-03-b650m-k`
3. Rolling restart (zero-downtime)
4. Pod moves to master node (`nmit-03-b650m-k`)

**Verify after migration:**
```bash
microk8s kubectl get pods -l app=attack-target -o wide
# Expected: pod on nmit-03-b650m-k

curl http://172.17.24.153:30080/healthz
# Expected: HTTP 200
```

---

## 9. Rollback (Return App to Victim Node)

```bash
cd /home/team36/MTG

./scripts/migration_control.sh rollback
```

**What happens:**
1. Verifies `vgst-04` is `Ready`
2. Uncordons `vgst-04`
3. Patches `nodeSelector` → `vgst-04`
4. Rolling restart
5. Pod returns to `vgst-04`
6. State file updated to `ROLLED_BACK_TO_VICTIM`

**Verify:**
```bash
microk8s kubectl get pods -l app=attack-target -o wide
# Expected: pod on vgst-04

curl http://172.17.15.183:30080/healthz
# Expected: HTTP 200
```

---

## 10. Full Demo Reset (Start Fresh)

```bash
cd /home/team36/MTG

# Full reset: uncordon nodes, patch back to vgst-04, clear logs
./scripts/demo_reset.sh

# Or step by step:
microk8s kubectl uncordon vgst-04
microk8s kubectl patch deployment attack-target --type=merge -p \
  '{"spec":{"template":{"spec":{"nodeSelector":{"kubernetes.io/hostname":"vgst-04"}}}}}'
microk8s kubectl rollout restart deployment/attack-target
microk8s kubectl rollout status deployment/attack-target --timeout=120s
```

---

## 11. Full Demo Step-by-Step Sequence

```
Terminal 1 (Master): python3 ml/attack_detector.py        # Start AI detector
Terminal 2 (Master): watch -n 2 microk8s kubectl get pods -o wide  # Watch pods

[Wait for baseline to complete — ~1 minute]

Terminal 3 (Master): sudo hping3 -V -c 50000 -S -p 30080 --flood 172.17.15.183

[AI detector detects attack after ~12-20 seconds]
[Migration auto-triggers]

Terminal 2: Observe pod moving from vgst-04 → nmit-03-b650m-k

Verify: curl http://172.17.24.153:30080/healthz   # App on master ✅

[Demonstration done — now rollback]

Terminal 2: ./scripts/migration_control.sh rollback

Verify: curl http://172.17.15.183:30080/healthz   # App back on victim ✅
```

---

## 12. Node Reference

| Variable | Value |
|---|---|
| Master node name | `nmit-03-b650m-k` |
| Master node IP | `172.17.24.153` |
| Worker node name | `vgst-04` |
| Worker node IP | `172.17.15.183` |
| NodePort | `30080` |
| App health URL (victim) | `http://172.17.15.183:30080/healthz` |
| App health URL (master) | `http://172.17.24.153:30080/healthz` |
| Calico VXLAN port | UDP 4789 |
| Kubelet API port | TCP 10250 |

---

## 13. Troubleshooting

### Pod stuck Pending after migration
```bash
microk8s kubectl describe pod -l app=attack-target | tail -20
# If NodeSelector mismatch: check if vgst-04 is cordoned
microk8s kubectl get nodes
microk8s kubectl uncordon vgst-04  # if needed
```

### App not reachable via NodePort after migration
```bash
# VXLAN may be blocked by UFW
# On vgst-04 — check and re-apply UFW rules (Section 2)
sudo ufw status verbose

# Restart Calico to refresh iptables
microk8s kubectl rollout restart daemonset/calico-node -n kube-system
```

### kubectl exec / logs fail (i/o timeout on port 10250)
```bash
# UFW on the target node is blocking kubelet API
# On the node where the pod resides, run:
sudo ufw allow 10250/tcp
sudo ufw reload
```

### AI detector: Prometheus not reachable
```bash
# Check if Prometheus is running
microk8s kubectl get pods -n monitoring | grep prometheus
# Default Prometheus URL used by detector:
# http://172.17.24.153:9090   (master node, port 9090)
# Override with env var:
PROMETHEUS_URL=http://<ip>:9090 python3 ml/attack_detector.py
```

### Demo reset if something goes wrong
```bash
cd /home/team36/MTG
./scripts/demo_reset.sh
```
