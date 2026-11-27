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
#   1. Flushes app state via POST /save, then saves web_state.json (kubectl cp)
#   2. Cordons the victim node (stops new pods scheduling on it)
#   3. Patches deployment nodeSelector → nmit-03-b650m-k (safe node)
#   4. Triggers rolling restart (old pod stays alive until new pod is Ready)
#   5. Waits for new pod to be Running on nmit-03-b650m-k
#   6. Restores web_state.json into the new pod
#   7. Prints migration summary (honest COMPLETE only if checkpoint succeeded)
# ==============================================================================

set -euo pipefail

ATTACKED_POD="${1:-}"
DEPLOYMENT="attack-target"
FROM_NODE="vgst-04"           # Victim  node: 172.17.15.183
TO_NODE="nmit-03-b650m-k"     # Safe    node: 172.17.24.153 (K8s master + migration dest)
KUBECTL="microk8s kubectl"
CHECKPOINT_LOCAL="/tmp/pod-migration-checkpoint/web_state.json"
CHECKPOINT_IN_POD="/app-storage/web_state.json"

mkdir -p "$(dirname "$CHECKPOINT_LOCAL")"

echo ""
echo "========================================================================"
echo " [Migration] SYN Flood Attack detected — initiating pod migration"
echo " Victim  (FROM) : $FROM_NODE (172.17.15.183)  ← hping3 target"
echo " Safe    (TO)   : $TO_NODE   (172.17.24.153)  ← safe destination (master)"
echo " Deployment     : $DEPLOYMENT"
echo "========================================================================"

# Track checkpoint outcome
CHECKPOINT_SAVED=false
CHECKPOINT_RESTORED=false
CHECKPOINT_ITEMS=0
CHECKPOINT_REQUESTS=0

# Step 1: Save checkpoint
echo ""
echo "[1/6] Saving application state checkpoint from attacked pod..."
if [ -n "$ATTACKED_POD" ] && $KUBECTL get pod "$ATTACKED_POD" &>/dev/null; then
    # Flush app state: POST /save so the file is fully up to date
    echo "      Flushing app state via /save endpoint..."
    $KUBECTL exec "$ATTACKED_POD" -- wget -qO- --post-data="" http://localhost:80/save 2>/dev/null || true

    # Copy web_state.json from pod
    if $KUBECTL cp "default/${ATTACKED_POD}:${CHECKPOINT_IN_POD}" "$CHECKPOINT_LOCAL" 2>/dev/null; then
        # Verify: file must exist and be valid JSON
        if [ -f "$CHECKPOINT_LOCAL" ] && python3 -c "import json,sys; d=json.load(open('$CHECKPOINT_LOCAL')); sys.exit(0)" 2>/dev/null; then
            CHECKPOINT_SAVED=true
            CHECKPOINT_ITEMS=$(python3 -c "import json; d=json.load(open('$CHECKPOINT_LOCAL')); print(len(d.get('items', [])))" 2>/dev/null || echo "0")
            CHECKPOINT_REQUESTS=$(python3 -c "import json; d=json.load(open('$CHECKPOINT_LOCAL')); print(d.get('requests_total', 0))" 2>/dev/null || echo "0")
            echo "      ✓ CHECKPOINT SAVE STATUS: SUCCESS"
            echo "        File : $CHECKPOINT_LOCAL"
            echo "        Items: $CHECKPOINT_ITEMS  |  Requests: $CHECKPOINT_REQUESTS"
        else
            echo "      [!] CHECKPOINT SAVE STATUS: FAILED — file missing or invalid JSON"
        fi
    else
        echo "      [!] CHECKPOINT SAVE STATUS: FAILED — kubectl cp returned error"
    fi
else
    echo "      [!] CHECKPOINT SAVE STATUS: SKIPPED — pod '$ATTACKED_POD' not found or not specified"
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
echo "[6/6] Restoring application state checkpoint into new pod..."
if [ "$CHECKPOINT_SAVED" = "true" ] && [ -n "$NEW_POD" ]; then
    sleep 4  # let the pod fully initialise
    if $KUBECTL cp "$CHECKPOINT_LOCAL" "default/${NEW_POD}:${CHECKPOINT_IN_POD}" 2>/dev/null; then
        # Verify: file landed in new pod
        if $KUBECTL exec "$NEW_POD" -- test -f "$CHECKPOINT_IN_POD" 2>/dev/null; then
            CHECKPOINT_RESTORED=true
            echo "      ✓ CHECKPOINT RESTORE STATUS: SUCCESS"
            echo "        File ${CHECKPOINT_IN_POD} confirmed in pod ${NEW_POD}"
        else
            echo "      [!] CHECKPOINT RESTORE STATUS: FAILED — file not found in new pod after cp"
        fi
    else
        echo "      [!] CHECKPOINT RESTORE STATUS: FAILED — kubectl cp into new pod returned error"
    fi
else
    echo "      [!] CHECKPOINT RESTORE STATUS: SKIPPED — no saved checkpoint to restore"
fi

# Update migration_state.json with checkpoint fields
STATE_DIR="/home/team36/MTG/migration_data/migration_history"
STATE_FILE="${STATE_DIR}/migration_state.json"
mkdir -p "${STATE_DIR}"
NOW_TS=$(date +"%Y-%m-%d %H:%M:%S")
MIGRATION_ID="MIG_$(date +%s)"

cat > "${STATE_FILE}" <<EOF
{
  "migration_id": "${MIGRATION_ID}",
  "status": "MIGRATED_TO_SAFE_NODE",
  "migration_timestamp": "${NOW_TS}",
  "source_node": "${FROM_NODE}",
  "source_ip": "172.17.15.183",
  "destination_node": "${TO_NODE}",
  "destination_ip": "172.17.24.153",
  "attacked_pod": "${ATTACKED_POD}",
  "new_pod": "${NEW_POD}",
  "new_node": "${NEW_NODE}",
  "affected_workloads": ["attack-target"],
  "victim_cordoned": true,
  "checkpoint_saved": ${CHECKPOINT_SAVED},
  "checkpoint_items_count": ${CHECKPOINT_ITEMS},
  "checkpoint_requests": ${CHECKPOINT_REQUESTS},
  "checkpoint_restored": ${CHECKPOINT_RESTORED},
  "result": "SUCCESS"
}
EOF
echo ""
echo "      ✓ Migration state written to ${STATE_FILE}"

echo ""
echo "========================================================================"
if [ "$CHECKPOINT_SAVED" = "true" ] && [ "$CHECKPOINT_RESTORED" = "true" ]; then
    echo " [✓] MIGRATION COMPLETE — Application state fully preserved & restored"
    echo "     Items checkpointed: ${CHECKPOINT_ITEMS}  |  Requests captured: ${CHECKPOINT_REQUESTS}"
elif [ "$CHECKPOINT_SAVED" = "true" ] && [ "$CHECKPOINT_RESTORED" = "false" ]; then
    echo " [!] POD MIGRATED — Checkpoint RESTORE FAILED"
    echo "     State was saved locally (${CHECKPOINT_LOCAL}) but not restored into new pod."
    echo "     App will start from scratch. Manual restore possible from local file."
elif [ "$CHECKPOINT_SAVED" = "false" ]; then
    echo " [!] POD MIGRATED — Checkpoint SAVE+RESTORE FAILED"
    echo "     No prior state was captured. App will start from scratch on new node."
fi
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
