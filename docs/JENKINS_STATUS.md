# Jenkins Status — Project B37

## Current Status: NOT INSTALLED / NOT INTEGRATED

Jenkins is **not** currently installed or integrated into Project B37.

```
$ which jenkins
(not found)

$ systemctl status jenkins
(no service found)
```

---

## Actual Migration Pipeline (as implemented)

The live migration pipeline runs **directly via shell script**, without any CI/CD orchestration layer:

```
ml/attack_detector.py
  └─► trigger_migration(pod_name)
        └─► subprocess.run(["bash", "scripts/migrate_pod.sh", pod_name])
              └─► microk8s kubectl (cordon, patch nodeSelector, rolling restart)
```

**Entry point:** `ml/attack_detector.py` — K-Means attack detection triggers `trigger_migration()`  
**Migration logic:** `scripts/migrate_pod.sh` — bash script that handles checkpoint, cordon, patch, wait, restore  
**Orchestration:** None — called inline as a subprocess from the Python detector

---

## Grafana Dashboard Note

The existing B37 Grafana dashboard (UID: `b37-traffic-monitor`) contains a panel labelled:

> **"Migration Count (Jenkins Builds)"**

This label is **incorrect** — it is a leftover from early planning when Jenkins was considered as the migration trigger. Jenkins has never been installed or used in this deployment. The metric tracked by that panel reflects direct script-based migrations, not Jenkins builds. The panel label should be corrected to reflect the actual migration mechanism.

---

## Cluster Information

| Role   | Hostname           | IP             |
|--------|--------------------|----------------|
| Safe (master) | nmit-03-b650m-k | 172.17.24.153 |
| Victim        | vgst-04         | 172.17.15.183 |

---

## Future Integration

A `Jenkinsfile` has been created at `/home/team36/MTG/Jenkinsfile` that **wraps** the existing scripts. It is ready to be loaded into a Jenkins job if Jenkins is installed in the future. See `docs/JENKINS_SETUP.md` for the installation and integration guide.

---

*Last updated: 2026-11-27 | Author: jenkins swarm agent*
