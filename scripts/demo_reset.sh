#!/usr/bin/env bash
# ==============================================================================
# scripts/demo_reset.sh — Reset the full demo environment for a fresh evaluation run
# Part of Project B37: AI Attack Detection & Automated Container Migration
#
# Usage: ./scripts/demo_reset.sh
#
# What this does:
#   1. Uncordons vgst-04 and master nodes (suppress errors)
#   2. Patches all 4 deployments back to nodeSelector: vgst-04
#   3. Triggers rolling restart for all 4 deployments
#   4. Resets the migration state JSON file to initial state
#   5. Truncates detection.log, migration.log, rollback.log
# ==============================================================================

set -euo pipefail

KUBECTL="microk8s kubectl"
NAMESPACE="default"
VICTIM_NODE="vgst-04"   # 172.17.15.183
MASTER_NODE="nmit-03-b650m-k"  # 172.17.24.153 — K8s control-plane + migration destination

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${BASE_DIR}/migration_data/migration_history"
STATE_FILE="${STATE_DIR}/migration_state.json"
HISTORY_LOG="${STATE_DIR}/history.log"
LOG_DIR="${BASE_DIR}/logs"

# 4 primary demo workloads (excludes bucketlist-node-c which is not reset here)
WORKLOADS=("web-app" "background-worker" "data-processor" "monitoring-app")

mkdir -p "${STATE_DIR}" "${LOG_DIR}"

timestamp() { date +"%Y-%m-%d %H:%M:%S"; }

echo ""
echo "=============================================================================="
echo "  PROJECT B37 — FULL DEMO ENVIRONMENT RESET"
echo "  Reset timestamp : $(timestamp)"
echo "  Victim node     : ${VICTIM_NODE} (172.17.15.183)"
echo "  Master node     : ${MASTER_NODE} (172.17.24.153)"
echo "=============================================================================="
echo ""

# ------------------------------------------------------------------------------
# Step 1: Uncordon nodes
# ------------------------------------------------------------------------------
echo "[1/5] Uncordoning cluster nodes (errors suppressed)..."
${KUBECTL} uncordon "${VICTIM_NODE}" 2>/dev/null \
    && echo "      ✓ Uncordoned ${VICTIM_NODE}" \
    || echo "      ~ ${VICTIM_NODE} was already uncordoned (or not found)"
${KUBECTL} uncordon "${MASTER_NODE}" 2>/dev/null \
    && echo "      ✓ Uncordoned ${MASTER_NODE}" \
    || echo "      ~ ${MASTER_NODE} was already uncordoned (or not found)"
echo ""

# ------------------------------------------------------------------------------
# Step 2: Patch all 4 deployments back to vgst-04
# ------------------------------------------------------------------------------
echo "[2/5] Patching deployments → nodeSelector: ${VICTIM_NODE}..."
for dep in "${WORKLOADS[@]}"; do
    if ${KUBECTL} get deployment "${dep}" -n "${NAMESPACE}" &>/dev/null 2>&1; then
        ${KUBECTL} patch deployment "${dep}" -n "${NAMESPACE}" --type=merge -p "{
          \"spec\": {
            \"template\": {
              \"spec\": {
                \"nodeSelector\": {
                  \"kubernetes.io/hostname\": \"${VICTIM_NODE}\"
                }
              }
            }
          }
        }" 2>/dev/null && echo "      ✓ Patched deployment/${dep} → ${VICTIM_NODE}" \
                       || echo "      [!] Could not patch deployment/${dep} (skipping)"
    else
        echo "      [!] Deployment '${dep}' not found in namespace '${NAMESPACE}' — skipping"
    fi
done
echo ""

# ------------------------------------------------------------------------------
# Step 3: Rolling restart all 4 deployments
# ------------------------------------------------------------------------------
echo "[3/5] Triggering rolling restart for all deployments..."
for dep in "${WORKLOADS[@]}"; do
    if ${KUBECTL} get deployment "${dep}" -n "${NAMESPACE}" &>/dev/null 2>&1; then
        ${KUBECTL} rollout restart deployment/"${dep}" -n "${NAMESPACE}" 2>/dev/null \
            && echo "      ✓ Rollout restart triggered: ${dep}" \
            || echo "      [!] Could not restart deployment/${dep} (skipping)"
    fi
done
echo ""

# ------------------------------------------------------------------------------
# Step 4: Reset migration state JSON
# ------------------------------------------------------------------------------
echo "[4/5] Resetting migration state file..."
NOW=$(timestamp)
cat <<EOF > "${STATE_FILE}"
{
  "status": "RESET",
  "active_node": "${VICTIM_NODE}",
  "victim_ip": "172.17.15.183",
  "reset_timestamp": "${NOW}",
  "note": "Full demo reset via demo_reset.sh"
}
EOF
echo "      ✓ State reset: ${STATE_FILE}"

# Log reset to history
echo "[$(timestamp)] RESET: demo_reset.sh executed. Nodes uncordoned. Workloads patched to ${VICTIM_NODE}." >> "${HISTORY_LOG}"
echo ""

# ------------------------------------------------------------------------------
# Step 5: Truncate log files
# ------------------------------------------------------------------------------
echo "[5/5] Truncating log files (keeping files, clearing content)..."
for logfile in detection.log migration.log rollback.log; do
    FPATH="${LOG_DIR}/${logfile}"
    # Create the file if it doesn't exist, then truncate it
    > "${FPATH}" 2>/dev/null && echo "      ✓ Cleared: ${FPATH}" \
                             || echo "      [!] Could not clear: ${FPATH}"
done
echo ""

# ------------------------------------------------------------------------------
# Summary
# ------------------------------------------------------------------------------
echo "=============================================================================="
echo "  [✓] DEMO ENVIRONMENT RESET COMPLETE"
echo ""
echo "  Nodes uncordoned   : ${VICTIM_NODE}, ${MASTER_NODE}"
echo "  Deployments reset  : ${WORKLOADS[*]}"
echo "  Migration state    : RESET (active_node = ${VICTIM_NODE})"
echo "  Logs cleared       : detection.log, migration.log, rollback.log"
echo ""
echo "  Next steps:"
echo "    - Wait for rollouts: ${KUBECTL} rollout status deployment/<name>"
echo "    - Verify pods:       ${KUBECTL} get pods -o wide -n ${NAMESPACE}"
echo "    - Run status:        ./scripts/migration_control.sh status"
echo "=============================================================================="
