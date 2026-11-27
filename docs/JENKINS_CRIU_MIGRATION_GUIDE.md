# Jenkins CI/CD + Application Checkpoint Migration Guide
## Project B37 — AI-Based Adaptive Attack Detection and Automated Container Mitigation

> **Note:** "CRIU" in the context of this project refers to **application-level state checkpointing** (`kubectl cp web_state.json`), not CRIU process-level checkpoint. CRIU binary is not available in Ubuntu 24.04 (Noble) and cannot be installed via `apt`. Application-level checkpointing is the implemented and verified approach.

---

## 1. Environment

| System | Hostname | IP | Role |
|--------|----------|----|------|
| Safe Node | `nmit-03-b650m-k` | `172.17.24.153` | K8s master + migration destination + Jenkins host |
| Victim Node | `vgst-04` | `172.17.15.183` | K8s worker + attack target |

**Application:**
- Deployment: `attack-target`
- Namespace: `default`
- NodePort: `30080`
- Health endpoint: `/healthz`
- State file: `/app-storage/web_state.json`

---

## 2. Jenkins Installation and Configuration

Jenkins is deployed as a Kubernetes pod in the `jenkins` namespace on the safe node.

### 2.1 Verify Jenkins is Running

```bash
microk8s kubectl get pods -n jenkins
microk8s kubectl get svc -n jenkins
```

Expected output:
```
NAME                      READY   STATUS    RESTARTS   AGE
jenkins-f5dc4d7d6-9q2w2   1/1     Running   0          ...

NAME      TYPE       CLUSTER-IP    EXTERNAL-IP   PORT(S)
jenkins   NodePort   10.x.x.x      <none>        8080:32100/TCP, 50000:32150/TCP
```

### 2.2 Access Jenkins

- **Web UI:** http://172.17.24.153:32100
- **Credentials:** `admin` / `admin123`

### 2.3 If Jenkins Pod is Pending

The pod may be stuck Pending due to a wrong `nodeSelector`. Fix:

```bash
microk8s kubectl patch deployment jenkins -n jenkins \
  --type=json \
  -p='[{"op":"replace","path":"/spec/template/spec/nodeSelector/kubernetes.io~1hostname","value":"nmit-03-b650m-k"}]'

microk8s kubectl rollout status deployment/jenkins -n jenkins --timeout=120s
```

### 2.4 Verify Jenkins API

```bash
curl -s -u admin:admin123 http://172.17.24.153:32100/api/json | python3 -m json.tool | head -20
```

---

## 3. Required Plugins

The following plugins are installed (verified post-restart):

| Plugin | Purpose |
|--------|---------|
| `workflow-aggregator` | Pipeline support (installs workflow-job, workflow-cps, etc.) |
| `workflow-job` | Pipeline job type |
| `git` | Git SCM integration |
| `credentials-binding` | Secure credential injection |
| `build-timeout` | Build timeout support |
| `durable-task` | Long-running shell steps |

### 3.1 Install Plugins (if missing)

**Via REST API (recommended):**
```bash
python3 - << 'EOF'
import requests
BASE = "http://172.17.24.153:32100"
s = requests.Session(); s.auth = ("admin", "admin123")
cr = s.get(f"{BASE}/crumbIssuer/api/json").json()
crumb = {cr['crumbRequestField']: cr['crumb']}
for p in ["workflow-aggregator", "git", "pipeline-stage-view"]:
    xml = f'<jenkins><install plugin="{p}@latest"/></jenkins>'
    r = s.post(f"{BASE}/pluginManager/installNecessaryPlugins",
               headers={**crumb, "Content-Type": "text/xml"}, data=xml)
    print(f"{p}: HTTP {r.status_code}")
EOF
```

Then restart Jenkins (keeps pod alive):
```bash
python3 -c "
import requests, time
s = requests.Session(); s.auth = ('admin','admin123')
cr = s.get('http://172.17.24.153:32100/crumbIssuer/api/json').json()
s.post('http://172.17.24.153:32100/safeRestart', headers={cr['crumbRequestField']:cr['crumb']})
print('Restarting...')
time.sleep(30)
print('Done:', s.get('http://172.17.24.153:32100/api/json').status_code)
"
```

> **Warning:** Jenkins `jenkins_home` uses `emptyDir` storage. Pod restarts (not safeRestart) wipe all configuration. Jobs are recreated from ConfigMap Groovy init scripts on each pod restart. See §10 for persistence strategy.

---

## 4. Jenkins Credentials Configuration

Jenkins uses HTTP Basic Auth for the REST API. Credentials are stored in environment variables:

| Variable | Default Value |
|----------|--------------|
| `JENKINS_URL` | `http://172.17.24.153:32100` |
| `JENKINS_USER` | `admin` |
| `JENKINS_PASSWORD` | `admin123` |
| `JENKINS_JOB` | `b37-migration-pipeline` |

These can be overridden when running the detector:
```bash
JENKINS_PASSWORD=newpass python3 ml/attack_detector.py
```

---

## 5. Jenkins Agent Configuration

Jenkins runs commands directly on the master node (`nmit-03-b650m-k`). The `setup-kubectl` init container copies the kubectl configuration to `/root/.kube/config` inside the pod.

```bash
# Verify kubectl works inside Jenkins pod
JENKINS_POD=$(microk8s kubectl get pod -n jenkins -l app=jenkins -o jsonpath='{.items[0].metadata.name}')
microk8s kubectl exec -n jenkins $JENKINS_POD -- microk8s kubectl get nodes
```

---

## 6. CRIU Checkpoint — Why Not Available

CRIU (Checkpoint/Restore in Userspace) is **not available** in this environment:

| Check | Result |
|-------|--------|
| Ubuntu version | 24.04 Noble |
| `apt-cache policy criu` | Candidate: (none) — not in noble repository |
| OpenSUSE CRIU PPA | HTTP 404 — unreachable |
| CRIU snap package | Not available |
| Kernel `CONFIG_CHECKPOINT_RESTORE` | ✓ Present |
| Container capabilities (`SYS_PTRACE`, `NET_ADMIN`) | ✗ Not granted |
| Kernel versions across nodes | 7.0.0-30 (vgst-04) vs 7.0.0-38 (nmit-03-b650m-k) — incompatible |

**Decision:** Use application-level checkpoint (`kubectl cp web_state.json`) — this preserves actual application state (request count, item list, resume count) across migrations.

---

## 7. CRIU Compatibility Requirements (For Reference)

If CRIU were available (future environment), these conditions would be needed:

```bash
# 1. Install CRIU
sudo apt-get install -y criu  # (Ubuntu 22.04 only)

# 2. Grant capabilities to container
# In k8s/attack-target-deployment.yaml:
#   securityContext:
#     capabilities:
#       add: ["SYS_PTRACE", "NET_ADMIN", "SYS_ADMIN"]

# 3. Enable containerd checkpoint support
# /var/snap/microk8s/current/args/containerd:
#   --snapshotter=overlayfs (not zfs)

# 4. Same kernel version on both nodes (required for image compatibility)
```

---

## 8. Application Checkpoint Creation

The checkpoint saves `/app-storage/web_state.json` from the running pod.

### 8.1 Manual Checkpoint

```bash
POD=$(microk8s kubectl get pod -l app=attack-target -o jsonpath='{.items[0].metadata.name}')
mkdir -p /home/team36/MTG/migration_data/checkpoints/

# Save state
microk8s kubectl cp ${POD}:/app-storage/web_state.json \
    /home/team36/MTG/migration_data/checkpoints/web_state.json

# Verify
cat /home/team36/MTG/migration_data/checkpoints/web_state.json
```

Expected checkpoint contents:
```json
{
  "requests_total": 2478,
  "items": ["item_1", "item_2", ...],
  "migrations_resumed": 1,
  "node": "vgst-04",
  "last_checkpoint": "2026-11-27T13:44:44"
}
```

### 8.2 Automated Checkpoint (via migrate_pod.sh)

The checkpoint is created automatically by `scripts/migrate_pod.sh` when migration is triggered:

```bash
# Checkpoint is saved here:
ls /home/team36/MTG/migration_data/checkpoints/web_state.json
```

---

## 9. Checkpoint Restoration

### 9.1 Manual Restore

```bash
NEW_POD=$(microk8s kubectl get pod -l app=attack-target -o jsonpath='{.items[0].metadata.name}')

# Wait for pod to be Ready
microk8s kubectl wait --for=condition=Ready pod/${NEW_POD} --timeout=60s

# Copy checkpoint to new pod
microk8s kubectl cp \
    /home/team36/MTG/migration_data/checkpoints/web_state.json \
    ${NEW_POD}:/app-storage/web_state.json

# Restart pod to load state
microk8s kubectl rollout restart deployment/attack-target
microk8s kubectl rollout status deployment/attack-target --timeout=60s
```

### 9.2 Verify State Preservation

```bash
# Check resumed_count in health endpoint — it increments on each restore
curl -s http://172.17.24.153:30080/healthz | python3 -m json.tool
```

Expected (after migration):
```json
{
  "status": "healthy",
  "node": "nmit-03-b650m-k",
  "requests_served": 2478,
  "items_count": 30,
  "resumed_count": 1,
  "last_checkpoint": "2026-11-27T13:44:44"
}
```

`resumed_count >= 1` proves state was preserved from the checkpoint.

---

## 10. Jenkins Pipeline Execution

### 10.1 Available Jenkins Jobs

| Job | Type | Purpose |
|-----|------|---------|
| `b37-migration-pipeline` | Pipeline | Full 21-stage attack-triggered migration |
| `b37-rollback` | Pipeline | Roll application back to victim node |
| `container-migration` | FreeStyle | Legacy migration job (kept for compatibility) |

### 10.2 Trigger Migration Pipeline Manually

```bash
python3 - << 'EOF'
import requests
BASE = "http://172.17.24.153:32100"
s = requests.Session(); s.auth = ("admin", "admin123")
cr = s.get(f"{BASE}/crumbIssuer/api/json").json()
crumb = {cr['crumbRequestField']: cr['crumb']}

import subprocess
pod = subprocess.check_output(
    ["microk8s","kubectl","get","pod","-l","app=attack-target",
     "-o","jsonpath={.items[0].metadata.name}"], text=True
).strip()

r = s.post(f"{BASE}/job/b37-migration-pipeline/buildWithParameters",
    headers=crumb,
    params={
        "POD_NAME": pod,
        "DEPLOYMENT_NAME": "attack-target",
        "VICTIM_NODE": "vgst-04",
        "SAFE_NODE": "nmit-03-b650m-k",
        "ATTACK_ID": "MANUAL_001",
        "CHECKPOINT_ID": "CP_MANUAL_001",
        "NAMESPACE": "default",
        "DRY_RUN": "false",
    }
)
print(f"Triggered: HTTP {r.status_code}")
print(f"Build URL: {BASE}/job/b37-migration-pipeline/")
EOF
```

### 10.3 Monitor Pipeline Build

```bash
# Via web browser:
# http://172.17.24.153:32100/job/b37-migration-pipeline/

# Via API:
BUILD_NUM=1
curl -s -u admin:admin123 \
  http://172.17.24.153:32100/job/b37-migration-pipeline/${BUILD_NUM}/api/json \
  | python3 -c "import json,sys; d=json.load(sys.stdin); print('Result:', d.get('result'), 'Building:', d.get('building'))"
```

---

## 11. Full Attack Detection Execution

This is the primary end-to-end workflow.

### 11.1 Ensure Application is on Victim Node

```bash
# Check current pod location
microk8s kubectl get pod -l app=attack-target -o wide

# If pod is on safe node, run rollback first (see §12)
# Then uncordon victim:
microk8s kubectl uncordon vgst-04

# Patch deployment to victim node
microk8s kubectl patch deployment attack-target \
  --type=json \
  -p='[{"op":"replace","path":"/spec/template/spec/nodeSelector/kubernetes.io~1hostname","value":"vgst-04"}]'

microk8s kubectl rollout restart deployment/attack-target
microk8s kubectl rollout status deployment/attack-target --timeout=60s
```

### 11.2 Start K-Means Attack Detector

```bash
cd /home/team36/MTG
python3 ml/attack_detector.py
```

The detector will:
1. Collect 12 baseline samples (≈48 seconds)
2. Train live K-Means on those samples
3. Begin monitoring network traffic on `vgst-04`
4. When attack is detected 3× consecutively → trigger `b37-migration-pipeline` via Jenkins REST API

### 11.3 Simulate TCP SYN Flood Attack (from safe node)

In a separate terminal:

```bash
# Requires hping3
sudo hping3 -S --flood -V -p 30080 172.17.15.183
```

Or use the existing attack script:
```bash
cd /home/team36/MTG
sudo python3 scripts/syn_flood.py --target 172.17.15.183 --port 30080
```

### 11.4 Expected Sequence

```
[*] Baseline phase: collecting 12 samples...
[*] Live K-Means model trained. Attack cluster: 1
[*] Monitoring vgst-04 (172.17.15.183)...
[!] ANOMALY detected (Z-score: 4.21)
[!] Anomaly confirmed 1/3
[!] Anomaly confirmed 2/3
[!] ATTACK CONFIRMED (3/3) — triggering Jenkins pipeline
[*] Triggering Jenkins pipeline 'b37-migration-pipeline' for pod=attack-target-xxx...
[✓] Jenkins build #1 triggered
[*] Jenkins build #1 started — polling for completion...
[✓] Jenkins build #1 SUCCEEDED
[*] Switching monitoring target to nmit-03-b650m-k
```

---

## 12. Rollback

### 12.1 Via Jenkins Pipeline

```bash
python3 - << 'EOF'
import requests
BASE = "http://172.17.24.153:32100"
s = requests.Session(); s.auth = ("admin", "admin123")
cr = s.get(f"{BASE}/crumbIssuer/api/json").json()
crumb = {cr['crumbRequestField']: cr['crumb']}
r = s.post(f"{BASE}/job/b37-rollback/buildWithParameters",
    headers=crumb,
    params={"DEPLOYMENT_NAME": "attack-target", "VICTIM_NODE": "vgst-04", "NAMESPACE": "default"}
)
print(f"Rollback triggered: HTTP {r.status_code}")
EOF
```

### 12.2 Via Shell Script

```bash
cd /home/team36/MTG
bash scripts/migration_control.sh rollback
```

### 12.3 Manual Rollback

```bash
microk8s kubectl uncordon vgst-04

microk8s kubectl patch deployment attack-target \
  --type=json \
  -p='[{"op":"replace","path":"/spec/template/spec/nodeSelector/kubernetes.io~1hostname","value":"vgst-04"}]'

microk8s kubectl rollout restart deployment/attack-target
microk8s kubectl rollout status deployment/attack-target --timeout=60s

# Verify
curl -s http://172.17.15.183:30080/healthz
```

---

## 13. Grafana Monitoring

Access Grafana: **http://172.17.24.153:32300**
- Default credentials: `admin` / `prom-operator`

### Key B37 Dashboard Panels

| Panel | Metric | Description |
|-------|--------|-------------|
| Attack Detection | `b37_attack_detected` | 0=Normal, 1=Warning, 2=Confirmed |
| Migration Status | `b37_migration_status` | 0=Normal, 1=Migrating, 2=MigratedToSafe, 3=RolledBack |
| Active Node | `b37_workload_node` | Which node hosts the pod |
| Checkpoint Saved | `b37_checkpoint_saved` | 1 if checkpoint exists |
| Checkpoint Restored | `b37_checkpoint_restored` | 1 if restored from checkpoint |
| App Response Time | `b37_app_response_ms` | /healthz latency in ms |
| Jenkins Build | `b37_jenkins_build_number` | Last Jenkins build number |
| Jenkins Success | `b37_jenkins_build_success` | 1=SUCCESS, 0=FAILURE, -1=Unknown |

### Start Metrics Exporter

```bash
cd /home/team36/MTG
python3 scripts/metrics_exporter.py &
# Exporter runs on port 9105
curl http://localhost:9105/metrics | grep b37_
```

---

## 14. Flask Dashboard

The Flask dashboard provides a live web UI.

```bash
cd /home/team36/MTG
python3 dashboard/app.py &
# Dashboard at http://172.17.24.153:5000
```

Dashboard panels:
- **Application Status** — current state badge (NORMAL / MIGRATING / MIGRATED / etc.)
- **Node Status** — pod location on victim/safe node
- **Migration Status** — checkpoint saved/restored, migration timestamps
- **Jenkins CI/CD Status** — build number, result, pipeline stage, link to build
- **Application Health** — /healthz response, resumed_count, items count
- **Attack Detection Log** — last 10 lines of detection.log

---

## 15. Troubleshooting

### Jenkins Pod Not Starting

```bash
microk8s kubectl describe pod -n jenkins -l app=jenkins | tail -30
# Fix: patch nodeSelector as shown in §2.3
```

### Jenkins Plugin Missing After Restart

The `jenkins_home` volume is `emptyDir` — plugins are wiped on pod restart. After each pod restart:
1. Wait for Groovy init scripts to recreate `container-migration` FreeStyle job
2. Re-run the plugin installation script from §3.1
3. Run `safeRestart` to load plugins (keeps pod alive)

**Permanent fix:** Use a PVC for `jenkins_home`:
```bash
microk8s kubectl apply -f k8s/jenkins/jenkins-pvc.yaml
# Then patch the Jenkins deployment to mount the PVC
```

### Jenkins Build Fails: "microk8s not found"

```bash
JENKINS_POD=$(microk8s kubectl get pod -n jenkins -l app=jenkins -o jsonpath='{.items[0].metadata.name}')
# Check if microk8s is accessible
microk8s kubectl exec -n jenkins $JENKINS_POD -- which microk8s
# Fix: add /snap/bin to PATH in Jenkinsfile environment block
```

### Attack Detector Falls Back to migrate_pod.sh

This happens when Jenkins is unreachable. Check:
```bash
curl -u admin:admin123 http://172.17.24.153:32100/api/json
```
If Jenkins is down, restart: `microk8s kubectl rollout restart deployment/jenkins -n jenkins`

### High Z-scores After Migration (79,000+)

The attack continues on the victim node after migration. This is expected — the detector switches monitoring to the safe node after migration and attack traffic on the victim no longer triggers re-migration.

### Application Not Accessible After Migration

```bash
# Check pod is Running on safe node
microk8s kubectl get pod -l app=attack-target -o wide

# Check NodePort service
microk8s kubectl get svc attack-target-service

# Test health
curl -v http://172.17.24.153:30080/healthz

# Check UFW rules (if blocked)
sudo ufw status | grep 30080
sudo ufw allow 30080/tcp
```

---

## 16. Test Verification Commands

```bash
# TEST 1: Jenkins accessible
curl -s -u admin:admin123 http://172.17.24.153:32100/api/json | python3 -c "import json,sys; d=json.load(sys.stdin); print('Jobs:', [j['name'] for j in d.get('jobs',[])])"

# TEST 2: kubectl works from Jenkins pod
JENKINS_POD=$(microk8s kubectl get pod -n jenkins -l app=jenkins -o jsonpath='{.items[0].metadata.name}')
microk8s kubectl exec -n jenkins $JENKINS_POD -- microk8s kubectl get nodes

# TEST 3: Pipeline job exists and is buildable
curl -s -u admin:admin123 http://172.17.24.153:32100/job/b37-migration-pipeline/api/json | python3 -c "import json,sys; d=json.load(sys.stdin); print('Class:', d.get('_class')); print('Buildable:', d.get('buildable'))"

# TEST 4: Jenkins trigger from Python (Jenkins functions)
python3 - << 'EOF'
import base64, urllib.request, urllib.parse, json
JENKINS_URL="http://172.17.24.153:32100"
creds = base64.b64encode(b"admin:admin123").decode()
req = urllib.request.Request(f"{JENKINS_URL}/crumbIssuer/api/json", headers={"Authorization": f"Basic {creds}"})
with urllib.request.urlopen(req, timeout=10) as r:
    crumb = json.load(r)
print("Crumb OK:", crumb['crumb'][:20])
req2 = urllib.request.Request(f"{JENKINS_URL}/job/b37-migration-pipeline/api/json", headers={"Authorization": f"Basic {creds}"})
with urllib.request.urlopen(req2, timeout=10) as r:
    info = json.load(r)
print("Pipeline job buildable:", info.get('buildable'))
print("Next build:", info.get('nextBuildNumber'))
EOF

# TEST 5: Application health check
curl -s http://172.17.24.153:30080/healthz | python3 -m json.tool

# TEST 6: Checkpoint file contents
POD=$(microk8s kubectl get pod -l app=attack-target -o jsonpath='{.items[0].metadata.name}')
microk8s kubectl cp ${POD}:/app-storage/web_state.json /tmp/cp_test.json
cat /tmp/cp_test.json | python3 -m json.tool

# TEST 7: Metrics exporter (if running)
curl -s http://localhost:9105/metrics | grep -E "b37_attack|b37_migration|b37_checkpoint|b37_jenkins"

# TEST 8: Flask dashboard health
curl -s http://172.17.24.153:5000/healthz

# TEST 9: Check resumed_count after migration
curl -s http://172.17.24.153:30080/healthz | python3 -c "import json,sys; d=json.load(sys.stdin); print('resumed_count:', d.get('resumed_count', d.get('migrations_resumed','?')))"

# TEST 10: Rollback pipeline exists
curl -s -u admin:admin123 http://172.17.24.153:32100/job/b37-rollback/api/json | python3 -c "import json,sys; d=json.load(sys.stdin); print('Rollback job buildable:', d.get('buildable'))"
```

---

## 17. Architecture Diagram

```
TCP SYN Flood Attack
        │
        ▼
   vgst-04 (Victim Node: 172.17.15.183)
   - attack-target pod (initially here)
   - Network traffic spikes
        │
        ▼
K-Means Anomaly Detector (ml/attack_detector.py)
   - Collects net_bytes_rate, packet_rate, cpu_rate from Prometheus
   - Re-trains KMeans(k=2) on baseline samples
   - Detects Z-score > ATTACK_THRESHOLD for 3 consecutive polls
        │  3× confirmed
        ▼
trigger_migration_via_jenkins()
   - Fetches CSRF crumb from Jenkins
   - POST /job/b37-migration-pipeline/buildWithParameters
   - Parameters: POD_NAME, DEPLOYMENT_NAME, VICTIM_NODE, SAFE_NODE, ATTACK_ID
        │
        ▼
Jenkins b37-migration-pipeline (21 stages)
   - Validate params → Check cluster → Verify pod
   - Freeze (cordon victim node)
   - App-Level Checkpoint (kubectl cp web_state.json)
   - Validate checkpoint → Transfer checkpoint
   - Execute migration (nodeSelector patch + rollout)
   - Restore state (kubectl cp to new pod)
   - Resume → Health verification
   - Update monitoring target → Record history
        │
        ▼
   nmit-03-b650m-k (Safe Node: 172.17.24.153)
   - attack-target pod migrated here
   - Application serving traffic
   - resumed_count++ (proves state preserved)
        │
        ▼
Jenkins b37-rollback (manual trigger)
   - Uncordon vgst-04
   - Patch nodeSelector back to vgst-04
   - Rollout restart → Verify → Health check
   - Update migration_state.json: ROLLED_BACK_TO_VICTIM
```

---

## 18. File Reference

| File | Purpose |
|------|---------|
| `ml/attack_detector.py` | K-Means detector + Jenkins REST API trigger |
| `Jenkinsfile` | 21-stage declarative pipeline definition |
| `scripts/migrate_pod.sh` | Shell migration logic (called by Jenkins pipeline) |
| `scripts/migration_control.sh` | Rollback and status control script |
| `scripts/metrics_exporter.py` | Prometheus metrics server (port 9105) |
| `dashboard/app.py` | Flask live dashboard (port 5000) |
| `k8s/grafana/b37_dashboard_updated.json` | Grafana dashboard JSON |
| `migration_data/migration_history/migration_state.json` | Live migration state |
| `migration_data/checkpoints/web_state.json` | Application state checkpoint |
| `logs/detection.log` | K-Means detection log |
| `logs/migration.log` | Migration event log |
| `docs/JENKINS_STATUS.md` | Jenkins deployment status notes |
| `docs/JENKINS_SETUP.md` | Jenkins setup commands |
| `docs/JENKINS_CRIU_MIGRATION_GUIDE.md` | This file |

---

*Last updated: 2026-11-27 | Project B37 | 2-Node Architecture*
