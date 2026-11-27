#!/usr/bin/env bash
# ==============================================================================
# scripts/migrate_pod.sh — Project B37
# Called by ml/attack_detector.py when an attack is confirmed via KMeans
# detection on the master node.
#
# 2-Node Cluster Role Mapping:
#   VICTIM  : vgst-04         (172.17.15.183) — hping3 SYN flood target, hosts web app
#   SAFE    : nmit-03-b650m-k (172.17.24.153) — K8s control-plane + migration destination
#
# Usage:
#   bash scripts/migrate_pod.sh <attacked-pod-name>
#
# What it does:
#   1. Saves the running task checkpoint from the attacked pod (kubectl cp)
#   2. Cordons the victim node (stops new pods scheduling on it)
#   3. Patches deployment nodeSelector → nmit-03-b650m-k (safe node)
#   4. Triggers rolling restart (old pod stays alive until new pod is Ready)
#   5. Waits for new pod to be Running on nmit-03-b650m-k
#   6. Restores the task checkpoint into the new pod
#   7. Prints migration summary
# ==============================================================================

set -euo pipefail

ATTACKED_POD="${1:-}"
DEPLOYMENT="attack-target"
FROM_NODE="vgst-04"           # Victim  node: 172.17.15.183
TO_NODE="nmit-03-b650m-k"     # Safe    node: 172.17.24.153 (K8s master + migration dest)
KUBECTL="microk8s kubectl"
CHECKPOINT_LOCAL="/tmp/pod-migration-checkpoint/task_progress.txt"
CHECKPOINT_IN_POD="/app-storage/task_progress.txt"

mkdir -p "$(dirname "$CHECKPOINT_LOCAL")"

echo ""
echo "========================================================================"
echo " [Migration] SYN Flood Attack detected — initiating pod migration"
echo " Victim  (FROM) : $FROM_NODE (172.17.15.183)  ← hping3 target"
echo " Safe    (TO)   : $TO_NODE   (172.17.24.153)  ← safe destination (master)"
echo " Deployment     : $DEPLOYMENT"
echo "========================================================================"

# Step 1: Save checkpoint
echo ""
echo "[1/6] Saving task checkpoint from attacked pod..."
if [ -n "$ATTACKED_POD" ] && $KUBECTL exec "$ATTACKED_POD" -- test -f "$CHECKPOINT_IN_POD" 2>/dev/null; then
    $KUBECTL cp "default/${ATTACKED_POD}:${CHECKPOINT_IN_POD}" "$CHECKPOINT_LOCAL" 2>/dev/null \
        && echo "      ✓ Checkpoint saved locally at $CHECKPOINT_LOCAL" \
        || echo "      [!] kubectl cp failed — task will restart from scratch"
    echo "      Last 3 lines of checkpoint:"
    tail -3 "$CHECKPOINT_LOCAL" 2>/dev/null | sed 's/^/        /'
else
    echo "      [!] No checkpoint file found in pod — fresh start on new node"
fi

# Step 2: Cordon victim node
echo ""
echo "[2/6] Cordoning victim node: $FROM_NODE (172.17.15.183)..."
$KUBECTL cordon "$FROM_NODE"
echo "      ✓ Node cordoned — no new pods will schedule on $FROM_NODE"

# Step 3: Patch deployment to target safe node (master)
echo ""
echo "[3/6] Patching deployment nodeSelector → $TO_NODE (master node)..."
$KUBECTL patch deployment "$DEPLOYMENT" --type=merge -p "{
  \"spec\": {
    \"template\": {
      \"spec\": {
        \"nodeSelector\": {
          \"kubernetes.io/hostname\": \"$TO_NODE\"
        }
      }
    }
  }
}"
echo "      ✓ Deployment patched to target $TO_NODE"

# Step 4: Rolling restart
echo ""
echo "[4/6] Triggering rolling restart (RollingUpdate — zero downtime)..."
$KUBECTL rollout restart deployment/$DEPLOYMENT
echo "      ✓ Rolling restart initiated"

# Step 5: Wait for new pod
echo ""
echo "[5/6] Waiting for new pod to be Ready on $TO_NODE (timeout: 120s)..."
$KUBECTL rollout status deployment/$DEPLOYMENT --timeout=120s
echo "      ✓ Rollout complete!"

# Discover new pod
sleep 2
NEW_POD=$($KUBECTL get pod -l app=attack-target \
    -o jsonpath='{.items[?(@.status.phase=="Running")].metadata.name}' 2>/dev/null | awk '{print $1}')
NEW_NODE=$($KUBECTL get pod "$NEW_POD" -o jsonpath='{.spec.nodeName}' 2>/dev/null || echo "unknown")
echo "      New pod : $NEW_POD"
echo "      New node: $NEW_NODE"

# Step 6: Restore checkpoint into new pod
echo ""
echo "[6/6] Restoring task checkpoint into new pod..."
if [ -f "$CHECKPOINT_LOCAL" ] && [ -n "$NEW_POD" ]; then
    sleep 4  # let the pod fully initialise
    $KUBECTL cp "$CHECKPOINT_LOCAL" "default/${NEW_POD}:${CHECKPOINT_IN_POD}" 2>/dev/null \
        && echo "      ✓ Checkpoint restored — task will RESUME from last step" \
        || echo "      [!] Could not restore checkpoint — task will restart"
else
    echo "      [!] Skipped (no checkpoint or pod not found)"
fi

echo ""
echo "========================================================================"
echo " [✓] MIGRATION COMPLETE"
echo "     Pod    : $NEW_POD"
echo "     On node: $NEW_NODE (safe node — nmit-03-b650m-k, 172.17.24.153)"
echo ""
echo " Run to verify:"
echo "   microk8s kubectl get pods -l app=attack-target -o wide"
echo ""
echo " Test application:"
echo "   curl http://172.17.24.153:30080/healthz"
echo ""
echo " Uncordon $FROM_NODE when done (rollback):"
echo "   microk8s kubectl uncordon $FROM_NODE"
echo "========================================================================"

