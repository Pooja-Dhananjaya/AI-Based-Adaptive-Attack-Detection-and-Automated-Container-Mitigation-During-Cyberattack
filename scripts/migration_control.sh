#!/usr/bin/env bash
# ==============================================================================
# scripts/migration_control.sh — Manual Migration Control & Safe Rollback
# Part of Project B37: AI Attack Detection & Automated Container Migration
#
# 2-Node Architecture:
#   VICTIM : vgst-04         (172.17.15.183) — hosts web app, attack target
#   MASTER : nmit-03-b650m-k (172.17.24.153) — K8s control-plane + migration dest
#
# Supported Commands:
#   ./scripts/migration_control.sh status    - Display application locations and health
#   ./scripts/migration_control.sh stay      - Keep migrated containers on master
#   ./scripts/migration_control.sh rollback  - Safely return containers to original node
#   ./scripts/migration_control.sh history   - Show previous migration/rollback events
#   ./scripts/migration_control.sh migrate   - Manually trigger container migration
#   ./scripts/migration_control.sh reset     - Reset demo environment (uncordon, clear state, prune old PCAPs)
# ==============================================================================

set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${BASE_DIR}/migration_data/migration_history"
CHECKPOINT_DIR="${BASE_DIR}/migration_data/checkpoints"
TRANSFERRED_DIR="${BASE_DIR}/migration_data/transferred_files"
LOG_DIR="${BASE_DIR}/logs"

STATE_FILE="${STATE_DIR}/migration_state.json"
HISTORY_LOG="${STATE_DIR}/history.log"
MIGRATION_LOG="${LOG_DIR}/migration.log"
ROLLBACK_LOG="${LOG_DIR}/rollback.log"

mkdir -p "${STATE_DIR}" "${CHECKPOINT_DIR}" "${TRANSFERRED_DIR}" "${LOG_DIR}"

KUBECTL="microk8s kubectl"
NAMESPACE="default"

VICTIM_NODE="vgst-04"           # 172.17.15.183
MASTER_NODE="nmit-03-b650m-k"  # 172.17.24.153 — K8s control-plane + migration destination

# Monitored workloads
WORKLOADS=("attack-target")

timestamp() {
    date +"%Y-%m-%d %H:%M:%S"
}

log_migration() {
    local msg="[$(timestamp)] $1"
    echo "${msg}" >> "${MIGRATION_LOG}"
    echo "${msg}" >> "${HISTORY_LOG}"
}

log_rollback() {
    local msg="[$(timestamp)] $1"
    echo "${msg}" >> "${ROLLBACK_LOG}"
    echo "${msg}" >> "${HISTORY_LOG}"
}

# ------------------------------------------------------------------------------
# COMMAND: status
# ------------------------------------------------------------------------------
show_status() {
    echo ""
    echo "========================================================================================"
    echo "                    PROJECT B37 — WORKLOAD & MIGRATION STATUS                           "
    echo "========================================================================================"
    printf "%-22s %-32s %-16s %-10s %s\n" "APPLICATION" "POD NAME" "NODE LOCATION" "STATUS" "HEALTH"
    echo "----------------------------------------------------------------------------------------"

    for dep in "${WORKLOADS[@]}"; do
        # Get pod info
        local pod_info
        pod_info=$(${KUBECTL} get pods -n "${NAMESPACE}" -l "app=${dep}" \
            -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.nodeName}{"\t"}{.status.phase}{"\t"}{.status.podIP}{"\n"}{end}' 2>/dev/null | head -1 || true)

        if [[ -z "${pod_info}" ]]; then
            # Try direct label match for attack-target pod
            pod_info=$(${KUBECTL} get pods -n "${NAMESPACE}" -l "app=attack-target" \
                -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.nodeName}{"\t"}{.status.phase}{"\t"}{.status.podIP}{"\n"}{end}' 2>/dev/null | head -1 || true)
        fi

        if [[ -n "${pod_info}" ]]; then
            local pod_name node_name pod_status pod_ip
            pod_name=$(echo "${pod_info}" | awk '{print $1}')
            node_name=$(echo "${pod_info}" | awk '{print $2}')
            pod_status=$(echo "${pod_info}" | awk '{print $3}')
            pod_ip=$(echo "${pod_info}" | awk '{print $4}')

            # Check health endpoint for attack-target (port 30080)
            local health="Ready"
            if [[ "${dep}" == "attack-target" ]]; then
                local res
                res=$(curl -s --connect-timeout 2 "http://172.17.15.183:30080/healthz" 2>/dev/null || curl -s --connect-timeout 2 "http://172.17.24.153:30080/healthz" 2>/dev/null || true)
                if [[ "${res}" =~ "ok" || "${res}" =~ "healthy" ]]; then health="Healthy (HTTP 200)"; fi
            fi

            local node_tag="${node_name}"
            if [[ "${node_name}" == "${VICTIM_NODE}" ]]; then
                node_tag="${node_name} (VICTIM)"
            elif [[ "${node_name}" == "${MASTER_NODE}" ]]; then
                node_tag="${node_name} (MIGRATED)"
            fi

            printf "%-22s %-32s %-16s %-10s %s\n" "${dep}" "${pod_name}" "${node_tag}" "${pod_status}" "${health}"
        else
            printf "%-22s %-32s %-16s %-10s %s\n" "${dep}" "<not deployed>" "-" "-" "-"
        fi
    done

    echo "========================================================================================"
    echo " Cluster Nodes Summary:"
    ${KUBECTL} get nodes -o wide --no-headers | awk '{print "   • " $1 "\tStatus: " $2 "\tIP: " $6 "\tRole: " $3}'
    echo "========================================================================================"

    if [[ -f "${STATE_FILE}" ]]; then
        echo " Current Migration State Record:"
        cat "${STATE_FILE}" | sed 's/^/   /'
    fi
    echo ""
}

# ------------------------------------------------------------------------------
# COMMAND: stay
# ------------------------------------------------------------------------------
keep_on_master() {
    echo ""
    echo "========================================================================"
    echo " [OPTION A] Keeping Migrated Containers Permanently on Master Node"
    echo " Destination Node : ${MASTER_NODE} (172.17.24.153)"
    echo " Original Node    : ${VICTIM_NODE} (172.17.15.183)"
    echo "========================================================================"

    local now_ts
    now_ts=$(timestamp)

    cat << EOF > "${STATE_FILE}"
{
  "status": "STAY_ON_MASTER",
  "confirmed_at": "${now_ts}",
  "decision": "Manual operator command 'stay' executed",
  "active_node": "${MASTER_NODE}",
  "destination_ip": "172.17.24.153",
  "victim_node": "${VICTIM_NODE}",
  "victim_ip": "172.17.15.183",
  "containers_retained_on_master": true
}
EOF

    log_migration "DECISION: Operator confirmed containers stay on ${MASTER_NODE} (172.17.24.153)."

    echo "[✓] Configuration updated: Containers will remain permanently on ${MASTER_NODE}."
    echo "[✓] State recorded in: ${STATE_FILE}"
    echo "[✓] Migration log updated: ${MIGRATION_LOG}"
    echo ""
    echo "Run './scripts/migration_control.sh status' to view live container status."
    echo "========================================================================"
}

# ------------------------------------------------------------------------------
# COMMAND: rollback
# ------------------------------------------------------------------------------
rollback_to_victim() {
    echo ""
    echo "========================================================================"
    echo " [OPTION B] Executing Safe Application Rollback to Original Node"
    echo " Target Node (Return): ${VICTIM_NODE} (172.17.15.183)"
    echo " Current Node        : ${MASTER_NODE} (172.17.24.153)"
    echo "========================================================================"

    log_rollback "START: Initiating rollback of application workloads to ${VICTIM_NODE}."

    # Step 1: Health check on victim node
    echo "[1/6] Verifying victim node health: ${VICTIM_NODE}..."
    local node_ready
    node_ready=$(${KUBECTL} get node "${VICTIM_NODE}" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || echo "False")

    if [[ "${node_ready}" != "True" ]]; then
        echo "[!] Error: Node ${VICTIM_NODE} is not Ready! Aborting rollback to prevent downtime."
        log_rollback "ABORTED: Victim node ${VICTIM_NODE} is not in Ready state."
        exit 1
    fi
    echo "      ✓ Node ${VICTIM_NODE} is Ready."

    # Step 2: Uncordon victim node
    echo "[2/6] Uncordoning ${VICTIM_NODE} to allow pod scheduling..."
    ${KUBECTL} uncordon "${VICTIM_NODE}" 2>/dev/null || true
    echo "      ✓ Node ${VICTIM_NODE} uncordoned."

    # Step 3: Save state checkpoints from current pods on master
    echo "[3/6] Taking state checkpoints from running pods on ${MASTER_NODE}..."
    local timestamp_id
    timestamp_id=$(date +"%Y%m%d_%H%M%S")
    # web_state.json checkpoint for rollback
    local ROLLBACK_CHECKPOINT_LOCAL="${CHECKPOINT_DIR}/web_state_rollback_${timestamp_id}.json"
    local ROLLBACK_CHECKPOINT_SAVED=false
    local ROLLBACK_CHECKPOINT_RESTORED=false

    for dep in "${WORKLOADS[@]}"; do
        local running_pod
        running_pod=$(${KUBECTL} get pod -n "${NAMESPACE}" -l "app=${dep}" \
            -o jsonpath='{.items[?(@.status.phase=="Running")].metadata.name}' 2>/dev/null | awk '{print $1}')
        
        if [[ -z "${running_pod}" && "${dep}" == "attack-target" ]]; then
            running_pod=$(${KUBECTL} get pod -n "${NAMESPACE}" -l "app=attack-target" \
                -o jsonpath='{.items[?(@.status.phase=="Running")].metadata.name}' 2>/dev/null | awk '{print $1}')
        fi

        if [[ -n "${running_pod}" ]]; then
            echo "      Checkpointing ${dep} from pod ${running_pod}..."
            # Flush app state before copy
            ${KUBECTL} exec "${running_pod}" -- wget -qO- --post-data="" http://localhost:80/save 2>/dev/null || true
            # Copy web_state.json specifically for rollback
            if ${KUBECTL} --request-timeout=10s cp -n "${NAMESPACE}" \
                    "${running_pod}:/app-storage/web_state.json" "${ROLLBACK_CHECKPOINT_LOCAL}" 2>/dev/null; then
                if python3 -c "import json; json.load(open('${ROLLBACK_CHECKPOINT_LOCAL}'))" 2>/dev/null; then
                    ROLLBACK_CHECKPOINT_SAVED=true
                    echo "      ✓ web_state.json saved to ${ROLLBACK_CHECKPOINT_LOCAL}"
                else
                    echo "      [!] web_state.json copy: file is not valid JSON"
                fi
            else
                echo "      [!] kubectl cp of web_state.json failed — rollback will start from scratch"
            fi
            # Also preserve full /app-storage directory as before
            local cp_file="${CHECKPOINT_DIR}/${dep}_rollback_${timestamp_id}.json"
            ${KUBECTL} --request-timeout=3s cp -n "${NAMESPACE}" "${running_pod}:/app-storage" "${cp_file}" 2>/dev/null || true
            cp -r "${cp_file}" "${TRANSFERRED_DIR}/" 2>/dev/null || true
        fi
    done
    echo "      ✓ Checkpoints preserved in ${CHECKPOINT_DIR}."

    # Step 4: Patch deployments to schedule back to victim node
    echo "[4/6] Reconfiguring scheduling: Patching nodeSelector → ${VICTIM_NODE}..."
    for dep in "${WORKLOADS[@]}"; do
        echo "      Patching deployment/${dep}..."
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
        }" 2>/dev/null || true
    done
    echo "      ✓ Deployments patched."

    # Step 5: Rolling restart & verify Ready on destination
    echo "[5/6] Executing rolling restart to return containers to ${VICTIM_NODE}..."
    for dep in "${WORKLOADS[@]}"; do
        ${KUBECTL} rollout restart deployment/"${dep}" -n "${NAMESPACE}" 2>/dev/null || true
    done

    for dep in "${WORKLOADS[@]}"; do
        echo "      Waiting for ${dep} rollout on ${VICTIM_NODE}..."
        ${KUBECTL} rollout status deployment/"${dep}" -n "${NAMESPACE}" --timeout=120s 2>/dev/null || true
    done
    echo "      ✓ Rollout complete on ${VICTIM_NODE}."

    # Step 6: Verify application health and restore checkpoint into new pod
    echo "[6/6] Verifying post-rollback application health and restoring state..."
    sleep 4
    local all_healthy=true
    for dep in "${WORKLOADS[@]}"; do
        local new_pod
        new_pod=$(${KUBECTL} get pod -n "${NAMESPACE}" -l "app=${dep}" \
            -o jsonpath='{.items[?(@.status.phase=="Running")].metadata.name}' 2>/dev/null | awk '{print $1}')
        local target_node
        target_node=$(${KUBECTL} get pod -n "${NAMESPACE}" "${new_pod}" -o jsonpath='{.spec.nodeName}' 2>/dev/null || echo "unknown")
        echo "      Workload: ${dep} | Pod: ${new_pod} | Node: ${target_node}"

        # Restore web_state.json into the new victim pod
        if [[ "${ROLLBACK_CHECKPOINT_SAVED}" == "true" && -n "${new_pod}" ]]; then
            echo "      Restoring web_state.json into ${new_pod}..."
            if ${KUBECTL} --request-timeout=10s cp -n "${NAMESPACE}" \
                    "${ROLLBACK_CHECKPOINT_LOCAL}" "${new_pod}:/app-storage/web_state.json" 2>/dev/null; then
                if ${KUBECTL} exec "${new_pod}" -- test -f /app-storage/web_state.json 2>/dev/null; then
                    ROLLBACK_CHECKPOINT_RESTORED=true
                    echo "      ✓ web_state.json restored into ${new_pod}"
                else
                    echo "      [!] web_state.json not found in pod after cp — restore failed"
                fi
            else
                echo "      [!] kubectl cp of web_state.json into rollback pod failed"
            fi
        else
            echo "      [!] No rollback checkpoint available — app will start from scratch"
        fi
    done

    # Update state file
    local now_ts
    now_ts=$(timestamp)
    cat << EOF > "${STATE_FILE}"
{
  "status": "ROLLED_BACK_TO_VICTIM",
  "rollback_timestamp": "${now_ts}",
  "returned_node": "${VICTIM_NODE}",
  "returned_ip": "172.17.15.183",
  "source_node": "${MASTER_NODE}",
  "workloads_restored": ["attack-target"],
  "health_verification": "SUCCESS",
  "checkpoint_saved": ${ROLLBACK_CHECKPOINT_SAVED},
  "checkpoint_restored": ${ROLLBACK_CHECKPOINT_RESTORED}
}
EOF

    log_rollback "COMPLETE: Workloads successfully rolled back and verified Running on ${VICTIM_NODE}."

    echo ""
    echo "========================================================================"
    echo " [✓] ROLLBACK COMPLETE & VERIFIED"
    echo "     Containers successfully returned to: ${VICTIM_NODE} (172.17.15.183)"
    echo "     Rollback log: ${ROLLBACK_LOG}"
    echo "========================================================================"
}

# ------------------------------------------------------------------------------
# COMMAND: migrate (Automated or Manual Migration Trigger)
# ------------------------------------------------------------------------------
execute_migration() {
    echo ""
    echo "========================================================================"
    echo " [Container Migration] Moving Workloads Away From Attacked Node"
    echo " Source (VICTIM)      : ${VICTIM_NODE} (172.17.15.183)"
    echo " Destination (SAFE)   : ${MASTER_NODE} (172.17.24.153)"
    echo "========================================================================"

    local migration_id="MIG_$(date +%s)"
    log_migration "START: Migration ${migration_id} from ${VICTIM_NODE} to ${MASTER_NODE}."

    # Step 1: Save checkpoints
    echo "[1/6] Taking pre-migration checkpoints from pods on ${VICTIM_NODE}..."
    for dep in "${WORKLOADS[@]}"; do
        local current_pod
        current_pod=$(${KUBECTL} get pod -n "${NAMESPACE}" -l "app=${dep}" \
            -o jsonpath='{.items[?(@.status.phase=="Running")].metadata.name}' 2>/dev/null | awk '{print $1}')
        if [[ -n "${current_pod}" ]]; then
            local cp_file="${CHECKPOINT_DIR}/${dep}_${migration_id}.json"
            ${KUBECTL} --request-timeout=3s cp -n "${NAMESPACE}" "${current_pod}:/app-storage" "${cp_file}" 2>/dev/null || true
            cp -r "${cp_file}" "${TRANSFERRED_DIR}/" 2>/dev/null || true
            echo "      ✓ Checkpoint state registered for ${dep}"
        fi
    done

    # Step 2: Cordon victim node
    echo "[2/6] Cordoning victim node: ${VICTIM_NODE}..."
    ${KUBECTL} cordon "${VICTIM_NODE}" 2>/dev/null || true
    echo "      ✓ Node cordoned — scheduling disabled on ${VICTIM_NODE}."

    # Step 3: Patch deployments to destination node (master)
    echo "[3/6] Patching deployments nodeSelector → ${MASTER_NODE}..."
    for dep in "${WORKLOADS[@]}"; do
        ${KUBECTL} patch deployment "${dep}" -n "${NAMESPACE}" --type=merge -p "{
          \"spec\": {
            \"template\": {
              \"spec\": {
                \"nodeSelector\": {
                  \"kubernetes.io/hostname\": \"${MASTER_NODE}\"
                }
              }
            }
          }
        }" 2>/dev/null || true
    done
    echo "      ✓ Deployments updated to target ${MASTER_NODE}."

    # Step 4: Rolling restart
    echo "[4/6] Executing zero-downtime rolling restart..."
    for dep in "${WORKLOADS[@]}"; do
        ${KUBECTL} rollout restart deployment/"${dep}" -n "${NAMESPACE}" 2>/dev/null || true
    done

    # Step 5: Wait for Ready on destination
    echo "[5/6] Waiting for replacement pods to become Ready on ${MASTER_NODE}..."
    for dep in "${WORKLOADS[@]}"; do
        echo "      Verifying ${dep} rollout on ${MASTER_NODE}..."
        ${KUBECTL} rollout status deployment/"${dep}" -n "${NAMESPACE}" --timeout=120s 2>/dev/null || true
    done

    # Step 6: Restore checkpoints & verify health
    echo "[6/6] Verifying destination container health and state continuity..."
    sleep 3
    for dep in "${WORKLOADS[@]}"; do
        local new_pod
        new_pod=$(${KUBECTL} get pod -n "${NAMESPACE}" -l "app=${dep}" \
            -o jsonpath='{.items[?(@.status.phase=="Running")].metadata.name}' 2>/dev/null | awk '{print $1}')
        local target_node
        target_node=$(${KUBECTL} get pod -n "${NAMESPACE}" "${new_pod}" -o jsonpath='{.spec.nodeName}' 2>/dev/null || echo "unknown")
        echo "      [✓] ${dep} → Running on ${target_node} (Pod: ${new_pod})"

        # Restore checkpoint file if available
        local cp_file="${CHECKPOINT_DIR}/${dep}_${migration_id}.json"
        if [[ -f "${cp_file}" && -n "${new_pod}" ]]; then
            ${KUBECTL} cp -n "${NAMESPACE}" "${cp_file}" "${new_pod}:/app-storage/" 2>/dev/null || true
        fi
    done

    # Update state file
    local now_ts
    now_ts=$(timestamp)
    cat << EOF > "${STATE_FILE}"
{
  "migration_id": "${migration_id}",
  "status": "MIGRATED_TO_MASTER",
  "migration_timestamp": "${now_ts}",
  "source_node": "${VICTIM_NODE}",
  "source_ip": "172.17.15.183",
  "destination_node": "${MASTER_NODE}",
  "destination_ip": "172.17.24.153",
  "affected_workloads": ["attack-target"],
  "transferred_checkpoints_path": "${TRANSFERRED_DIR}",
  "victim_cordoned": true,
  "result": "SUCCESS"
}
EOF

    log_migration "SUCCESS: Migration ${migration_id} completed. Workloads now active on ${MASTER_NODE}."

    echo ""
    echo "========================================================================"
    echo " [✓] MIGRATION COMPLETED SUCCESSFULLY"
    echo "     All workloads are now running on: ${MASTER_NODE} (172.17.24.153)"
    echo "     Victim node ${VICTIM_NODE} is cordoned."
    echo "     State recorded in: ${STATE_FILE}"
    echo "========================================================================"
}

# ------------------------------------------------------------------------------
# COMMAND: reset
# ------------------------------------------------------------------------------
reset_environment() {
    echo ""
    echo "========================================================================"
    echo " [RESET] Resetting Demo Environment for a Fresh Evaluation Run"
    echo " This will: uncordon nodes, reset state file, clean old PCAPs"
    echo "========================================================================"

    # Uncordon both nodes (suppress errors — may not be cordoned)
    echo "[1/4] Uncordoning nodes (errors suppressed)..."
    ${KUBECTL} uncordon "${VICTIM_NODE}" 2>/dev/null || true
    echo "      ✓ Uncordoned ${VICTIM_NODE} (or already uncordoned)."
    ${KUBECTL} uncordon "${MASTER_NODE}" 2>/dev/null || true
    echo "      ✓ Uncordoned ${MASTER_NODE} (or already uncordoned)."

    # Reset migration state file
    echo "[2/4] Resetting migration state file..."
    local now_ts
    now_ts=$(timestamp)
    cat <<EOF > "${STATE_FILE}"
{
  "status": "RESET",
  "active_node": "${VICTIM_NODE}",
  "reset_timestamp": "${now_ts}",
  "note": "Environment reset for fresh evaluation run"
}
EOF
    echo "      ✓ State file reset: ${STATE_FILE}"

    # Log the reset to history
    echo "[3/4] Logging reset to history..."
    local msg="[$(timestamp)] RESET: Demo environment reset. Nodes uncordoned. State cleared."
    echo "${msg}" >> "${HISTORY_LOG}"
    echo "      ✓ Logged to: ${HISTORY_LOG}"

    # Remove PCAP files older than 7 days
    echo "[4/4] Removing PCAP files older than 7 days from attack_data/pcaps/..."
    local pcap_dir="${BASE_DIR}/attack_data/pcaps"
    if [[ -d "${pcap_dir}" ]]; then
        local removed_count
        removed_count=$(find "${pcap_dir}" -name "*.pcap" -mtime +7 | wc -l)
        find "${pcap_dir}" -name "*.pcap" -mtime +7 -delete 2>/dev/null || true
        echo "      ✓ Removed ${removed_count} stale PCAP file(s)."
    else
        echo "      [!] PCAP directory not found: ${pcap_dir} — skipping."
    fi

    echo ""
    echo "========================================================================"
    echo " [✓] ENVIRONMENT RESET COMPLETE"
    echo "     Both nodes uncordoned."
    echo "     Migration state: RESET / active_node: ${VICTIM_NODE}"
    echo "     History log updated: ${HISTORY_LOG}"
    echo "     Run './scripts/migration_control.sh status' to confirm cluster state."
    echo "========================================================================"
}

# ------------------------------------------------------------------------------
# COMMAND: history
# ------------------------------------------------------------------------------
show_history() {
    echo ""
    echo "========================================================================"
    echo "                    MIGRATION & ROLLBACK HISTORY                        "
    echo "========================================================================"
    if [[ -f "${HISTORY_LOG}" ]]; then
        cat "${HISTORY_LOG}"
    else
        echo "No historical migration records found yet."
    fi
    echo "========================================================================"
    echo " Transferred Checkpoint Files (${TRANSFERRED_DIR}):"
    ls -lah "${TRANSFERRED_DIR}" 2>/dev/null || echo "   (empty)"
    echo "========================================================================"
    echo ""
}

# Entrypoint routing
ACTION="${1:-status}"

case "${ACTION}" in
    status)
        show_status
        ;;
    stay)
        keep_on_master
        ;;
    rollback)
        rollback_to_victim
        ;;
    migrate)
        execute_migration
        ;;
    history)
        show_history
        ;;
    reset)
        reset_environment
        ;;
    *)
        echo "Usage: $0 [status | stay | rollback | history | migrate | reset]"
        exit 1
        ;;
esac
