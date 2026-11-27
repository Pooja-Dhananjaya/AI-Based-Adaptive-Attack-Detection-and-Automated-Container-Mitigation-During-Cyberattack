# Jenkins Setup Guide — Project B37

## Important: Current State

> **Jenkins is NOT currently installed or in use.**  
> Live migrations run directly: `ml/attack_detector.py` → `scripts/migrate_pod.sh`  
> The `Jenkinsfile` at the repo root defines the **proposed future integration**.

---

## 1. Installing Jenkins

### Option A — APT (Ubuntu/Debian)

```bash
# Add Jenkins repository
curl -fsSL https://pkg.jenkins.io/debian-stable/jenkins.io-2023.key \
    | sudo tee /usr/share/keyrings/jenkins-keyring.asc > /dev/null

echo "deb [signed-by=/usr/share/keyrings/jenkins-keyring.asc] \
    https://pkg.jenkins.io/debian-stable binary/" \
    | sudo tee /etc/apt/sources.list.d/jenkins.list > /dev/null

sudo apt-get update
sudo apt-get install -y openjdk-17-jre jenkins

# Start and enable
sudo systemctl enable jenkins
sudo systemctl start jenkins

# Retrieve initial admin password
sudo cat /var/lib/jenkins/secrets/initialAdminPassword
```

Access: http://172.17.24.153:8080 (runs on the safe/master node)

### Option B — Docker

```bash
docker run -d \
  --name jenkins \
  --restart unless-stopped \
  -p 8080:8080 \
  -p 50000:50000 \
  -v jenkins_home:/var/jenkins_home \
  -v /usr/bin/microk8s:/usr/bin/microk8s \
  -v /home/team36/MTG:/home/team36/MTG \
  jenkins/jenkins:lts-jdk17
```

> **Note:** The Docker container needs access to `microk8s kubectl` on the host.
> Mount the kubeconfig or use `--network host` with appropriate RBAC.

---

## 2. Configuring the Jenkins Job

### 2.1 Required Plugins

Install via **Manage Jenkins → Plugins**:
- **Pipeline** (usually pre-installed)
- **Git** (to clone the repo)
- **Credentials Binding** (for secure credential injection)

### 2.2 Create a Pipeline Job

1. **New Item** → Enter name `b37-pod-migration` → Select **Pipeline** → OK
2. Under **Pipeline** section:
   - Definition: `Pipeline script from SCM`
   - SCM: `Git`
   - Repository URL: `file:///home/team36/MTG` (local) or remote Git URL
   - Branch: `*/main`
   - Script Path: `Jenkinsfile`
3. Click **Save**

### 2.3 Add Build Parameter

The job already declares the `ATTACKED_POD` string parameter in the Jenkinsfile.
On first run, Jenkins will auto-register it. You can also pre-configure it under
**This project is parameterized** in the job settings.

### 2.4 Credentials (if needed)

If the cluster requires authentication beyond the local microk8s kubeconfig:

1. **Manage Jenkins → Credentials → Global → Add Credentials**
2. Kind: `Secret file`, ID: `kubeconfig-b37`, upload kubeconfig
3. Uncomment the `KUBECONFIG = credentials('kubeconfig-b37')` line in the Jenkinsfile

**Never hard-code passwords, tokens, or keys in the Jenkinsfile.**
Use `credentials()` bindings or environment variable references only.

---

## 3. Triggering from ml/attack_detector.py via REST API

The Jenkins REST API (with CSRF crumb) can replace the current direct subprocess call.

### 3.1 Get a Crumb

```python
import requests

JENKINS_URL  = "http://172.17.24.153:8080"
JENKINS_USER = "admin"
JENKINS_TOKEN = "your-api-token"   # Generate at: User → Configure → API Token

crumb_resp = requests.get(
    f"{JENKINS_URL}/crumbIssuer/api/json",
    auth=(JENKINS_USER, JENKINS_TOKEN)
)
crumb_data = crumb_resp.json()
crumb_header = {crumb_data['crumbRequestField']: crumb_data['crumb']}
```

### 3.2 Trigger a Parameterized Build

```python
def trigger_jenkins_migration(pod_name: str) -> bool:
    """Trigger Jenkins migration pipeline via REST API."""
    resp = requests.post(
        f"{JENKINS_URL}/job/b37-pod-migration/buildWithParameters",
        auth=(JENKINS_USER, JENKINS_TOKEN),
        headers=crumb_header,
        params={"ATTACKED_POD": pod_name}
    )
    if resp.status_code in (200, 201):
        print(f"[Jenkins] Build triggered for pod: {pod_name}")
        return True
    else:
        print(f"[Jenkins] Trigger failed: HTTP {resp.status_code}")
        return False
```

### 3.3 Replacement for the Current trigger_migration() Call

In `ml/attack_detector.py`, the current implementation calls:

```python
subprocess.run(["bash", "scripts/migrate_pod.sh", pod_name], ...)
```

The Jenkins integration would replace this with:

```python
trigger_jenkins_migration(pod_name)
```

> **Do NOT modify `ml/attack_detector.py` until Jenkins is installed, tested, and
> validated.** The direct script path is the production path today.

---

## 4. Current Implementation (No Jenkins)

```
Attack Detected (K-Means, ml/attack_detector.py)
         │
         ▼
trigger_migration(attacked_pod)
         │
         ▼
subprocess.run(["bash", "scripts/migrate_pod.sh", attacked_pod])
         │
         ├─► kubectl cp web_state.json  (save checkpoint)
         ├─► kubectl cordon vgst-04     (isolate victim)
         ├─► kubectl patch deployment   (nodeSelector → safe node)
         ├─► kubectl rollout restart    (rolling update)
         ├─► wait for new pod Ready
         └─► kubectl cp web_state.json  (restore checkpoint)
```

No Jenkins. No CI/CD. No REST API. Pure subprocess execution.

---

## 5. Proposed Future Integration Path

```
Attack Detected (ml/attack_detector.py)
         │
         ▼
trigger_jenkins_migration(attacked_pod)   ← replaces subprocess call
         │  Jenkins REST API POST
         ▼
Jenkins: b37-pod-migration job
         │
         ├─ stage('Pre-flight Check')    → verify cluster health
         ├─ stage('Save Checkpoint')     → kubectl cp web_state.json
         ├─ stage('Migrate Pod')         → bash scripts/migrate_pod.sh
         ├─ stage('Verify Destination')  → curl health endpoint
         ├─ stage('Update State')        → update migration_state.json
         ├─ stage('Restore Checkpoint')  → kubectl cp into new pod
         └─ stage('Health Check')        → retry health check
         │
         ▼
post { success / failure notifications }
```

Benefits over direct execution:
- Build history and audit trail per migration
- Retry logic and failure notifications
- Parallel stage execution (future)
- Access control via Jenkins RBAC
- Dashboard via Blue Ocean or classic Jenkins UI

---

## 6. Quick Reference

| Item | Value |
|------|-------|
| Jenkins default port | 8080 |
| Suggested install host | nmit-03-b650m-k (172.17.24.153) |
| Job name | `b37-pod-migration` |
| Pipeline parameter | `ATTACKED_POD` (string) |
| Jenkinsfile location | `/home/team36/MTG/Jenkinsfile` |
| Trigger endpoint | `POST /job/b37-pod-migration/buildWithParameters` |
| Auth | Jenkins API token (never hard-code in source) |

---

*Last updated: 2026-11-27 | Author: jenkins swarm agent*
