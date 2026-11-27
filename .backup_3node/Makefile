.PHONY: help deploy-victim status capture-packets train-kmeans run-ml-pipeline detect-live attack-syn migration-stay migration-rollback migration-history migration-reset demo-reset

PYTHON  ?= python3
KUBECTL ?= microk8s kubectl

# ==============================================================================
# 3-Node Cluster Roles
#   VICTIM  : vgst-04         (172.17.15.183) — attack-target pod runs here
#   MONITOR : nmit-03-b650m-k (172.17.24.153) — attack detector + hping3
#   SAFE    : master          (172.17.30.4)   — migration destination
# ==============================================================================

help:
	@echo "========================================================================"
	@echo " Project B37: AI Attack Detection & Automated Container Migration"
	@echo "========================================================================"
	@echo ""
	@echo " SETUP"
	@echo "   make deploy-victim        - Deploy victim pod (attack-target) on vgst-04"
	@echo "   make status               - Show migration state & cluster overview"
	@echo ""
	@echo " ATTACK (run from monitor node: nmit-03-b650m-k)"
	@echo "   make attack-syn           - Launch hping3 TCP SYN flood → vgst-04:30080"
	@echo "   make capture-packets      - Capture live traffic to ml/data/output.pcap"
	@echo ""
	@echo " ML / DETECTION"
	@echo "   make train-kmeans         - Train K-Means model on PCAP features"
	@echo "   make run-ml-pipeline      - Run full clustering pipeline (K-Means + DBSCAN)"
	@echo "   make detect-live          - Start real-time K-Means detector → auto migration"
	@echo ""
	@echo " MIGRATION (run from master)"
	@echo "   make migration-stay       - Retain migrated pod permanently on master"
	@echo "   make migration-rollback   - Return pod to victim node (vgst-04)"
	@echo "   make migration-history    - View audit log of migrations/rollbacks"
	@echo "   make migration-reset      - Reset environment for a fresh demo run"
	@echo "   make demo-reset           - Full demo reset (uncordon + clean state)"
	@echo "========================================================================"

# ── Kubernetes ─────────────────────────────────────────────────────────────────

deploy-victim:
	$(KUBECTL) apply -f k8s/apps/attack-target.yaml
	$(KUBECTL) rollout status deployment/attack-target --timeout=120s

status:
	./scripts/migration_control.sh status

# ── Attack (run on monitor node) ───────────────────────────────────────────────

attack-syn:
	./attacks/hping3_syn_flood.sh 172.17.15.183 30080 50000

capture-packets:
	./scripts/packet_capture.sh capture 30 any

# ── Machine Learning ───────────────────────────────────────────────────────────

train-kmeans:
	$(PYTHON) ml/train_kmeans.py ml/data/trimed_set.csv ml/data/outputs/cluster_kmeans.png

run-ml-pipeline:
	$(PYTHON) ml/pipeline.py ml/data/trimed_set.csv

detect-live:
	$(PYTHON) ml/attack_detector.py

# ── Migration Control (run from master) ────────────────────────────────────────

migration-stay:
	./scripts/migration_control.sh stay

migration-rollback:
	./scripts/migration_control.sh rollback

migration-history:
	./scripts/migration_control.sh history

migration-reset:
	./scripts/migration_control.sh reset

demo-reset:
	./scripts/demo_reset.sh
