#!/usr/bin/env bash
# ==============================================================================
# scripts/master_status.sh — Master Node Application Status Display
# Part of Project B37: AI Attack Detection & Automated Container Migration
#
# Purpose:
#   Shows live application status for pods running on the master node.
#   Clearly identifies which pods have migrated FROM the victim node.
#   Run this from the master node or any node with cluster access.
#
# Usage:
#   ./scripts/master_status.sh [--watch]
#   --watch  : refresh every 5 seconds
# ==============================================================================

set -euo pipefail

KUBECTL="microk8s kubectl"
MASTER_NODE="${MASTER_NODE:-nmit-03-b650m-k}"
MASTER_IP="${MASTER_IP:-172.17.24.153}"
VICTIM_NODE="${VICTIM_NODE:-vgst-04}"
VICTIM_IP="${VICTIM_IP:-172.17.15.183}"
NAMESPACE="${NAMESPACE:-default}"
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_FILE="${BASE_DIR}/migration_data/migration_history/migration_state.json"
HISTORY_LOG="${BASE_DIR}/migration_data/migration_history/history.log"

BOLD="\033[1m"
GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
CYAN="\033[36m"
BLUE="\033[34m"
DIM="\033[2m"
RESET="\033[0m"
SEP="===================================================================="
THIN="--------------------------------------------------------------------"

WORKLOADS=("web-app" "background-worker" "data-processor" "monitoring-app" "attack-target")

timestamp() { date +"%Y-%m-%d %H:%M:%S"; }

# ── Determine migration status from state file ─────────────────────────────────
get_migration_status() {
    if [[ -f "${STATE_FILE}" ]]; then
        python3 -c "
import json, sys
try:
    d = json.load(open('${STATE_FILE}'))
    print(d.get('status', 'UNKNOWN'))
except Exception:
    print('UNKNOWN')
" 2>/dev/null || echo "UNKNOWN"
    else
        echo "NO_STATE_FILE"
    fi
}

get_active_node() {
    if [[ -f "${STATE_FILE}" ]]; then
        python3 -c "
import json
try:
    d = json.load(open('${STATE_FILE}'))
    print(d.get('active_node', 'unknown'))
except Exception:
    print('unknown')
" 2>/dev/null || echo "unknown"
    else
        echo "unknown"
    fi
}

run_once() {
    clear 2>/dev/null || true

    local MIG_STATUS
    MIG_STATUS=$(get_migration_status)
    local ACTIVE_NODE
    ACTIVE_NODE=$(get_active_node)

    echo ""
    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo -e "${BOLD}${CYAN}            MASTER NODE STATUS  —  Project B37${RESET}"
    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo -e " Snapshot at : $(timestamp)"
    echo ""

    # ── Master node identity ───────────────────────────────────────────────
    echo -e "${BOLD} SYSTEM IDENTITY${RESET}"
    echo -e " ${THIN}"

    NODE_STATUS=$(${KUBECTL} get node "${MASTER_NODE}" \
        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null \
        || echo "Unknown")
    KUBELET_VER=$(${KUBECTL} get node "${MASTER_NODE}" \
        -o jsonpath='{.status.nodeInfo.kubeletVersion}' 2>/dev/null || echo "N/A")
    OS_IMG=$(${KUBECTL} get node "${MASTER_NODE}" \
        -o jsonpath='{.status.nodeInfo.osImage}' 2>/dev/null || echo "N/A")
    CONTAINER_RT=$(${KUBECTL} get node "${MASTER_NODE}" \
        -o jsonpath='{.status.nodeInfo.containerRuntimeVersion}' 2>/dev/null || echo "N/A")

    if [[ "${NODE_STATUS}" == "True" ]]; then
        STATUS_DISPLAY="${GREEN}READY${RESET}"
    else
        STATUS_DISPLAY="${RED}NOT READY${RESET}"
    fi

    echo -e "  Hostname           : ${BOLD}${MASTER_NODE}${RESET}"
    echo -e "  IP Address         : ${MASTER_IP}"
    echo -e "  Role               : Kubernetes Master · AI Detector · Attack Launcher · Migration Destination"
    echo -e "  Kubernetes Status  : ${STATUS_DISPLAY}"
    echo -e "  Kubelet Version    : ${KUBELET_VER}"
    echo -e "  Container Runtime  : ${CONTAINER_RT}"
    echo -e "  OS                 : ${OS_IMG}"
    echo ""

    # ── Migration status banner ────────────────────────────────────────────
    echo -e "${BOLD} MIGRATION STATUS${RESET}"
    echo -e " ${THIN}"
    case "${MIG_STATUS}" in
        MIGRATED|STAY_ON_MASTER)
            echo -e "  ${GREEN}${BOLD}✓ MIGRATION COMPLETED — Applications are on MASTER${RESET}"
            echo -e "  ${GREEN}  Original Node : ${VICTIM_NODE} (${VICTIM_IP})${RESET}"
            echo -e "  ${GREEN}  Current Node  : ${MASTER_NODE} (${MASTER_IP})${RESET}"
            echo -e "  ${GREEN}  State         : ${MIG_STATUS}${RESET}"
            ;;
        ROLLED_BACK_TO_VICTIM)
            echo -e "  ${YELLOW}${BOLD}↩ ROLLED BACK — Applications returned to ${VICTIM_NODE}${RESET}"
            echo -e "  ${YELLOW}  Current Node  : ${ACTIVE_NODE}${RESET}"
            echo -e "  ${YELLOW}  State         : ${MIG_STATUS}${RESET}"
            ;;
        RESET)
            echo -e "  ${CYAN}  Demo environment was reset. Applications should be on ${ACTIVE_NODE}.${RESET}"
            ;;
        NO_STATE_FILE|UNKNOWN)
            echo -e "  ${DIM}  No migration has occurred yet, or state file not found.${RESET}"
            echo -e "  ${DIM}  State file: ${STATE_FILE}${RESET}"
            ;;
        *)
            echo -e "  State: ${MIG_STATUS}"
            ;;
    esac
    echo ""

    # ── All nodes overview ─────────────────────────────────────────────────
    echo -e "${BOLD} CLUSTER NODES${RESET}"
    echo -e " ${THIN}"
    ${KUBECTL} get nodes -o wide --no-headers 2>/dev/null | \
        awk '{
            status=$2; role=$3
            if (status=="Ready") colour="\033[32m"
            else colour="\033[31m"
            printf "  %s%-20s %-8s %-12s %-16s %-20s\033[0m\n",
                colour, $1, $2, $3, $6, $5
        }' \
        || echo "  (kubectl unavailable)"
    echo ""

    # ── All pods on master node ────────────────────────────────────────────
    echo -e "${BOLD} ALL PODS ON ${MASTER_NODE}${RESET}"
    echo -e " ${THIN}"
    POD_LINES=$(${KUBECTL} get pods -A -o wide --no-headers 2>/dev/null \
        | awk -v node="${MASTER_NODE}" '$8 == node || $7 == node {print}' || true)

    if [[ -z "${POD_LINES}" ]]; then
        echo -e "  ${DIM}  No application pods on ${MASTER_NODE} right now.${RESET}"
        echo -e "  ${DIM}  (Pods arrive here after Jenkins migration pipeline.)${RESET}"
    else
        printf "  ${BOLD}%-52s %-11s %-8s %-16s %-20s${RESET}\n" \
            "NAME" "READY" "STATUS" "POD-IP" "NAMESPACE"
        echo "  $(printf '%.0s-' {1..110})"
        echo "${POD_LINES}" | while IFS= read -r line; do
            NS=$(echo "${line}"  | awk '{print $1}')
            NM=$(echo "${line}"  | awk '{print $2}')
            RDY=$(echo "${line}" | awk '{print $3}')
            STAT=$(echo "${line}"| awk '{print $4}')
            PIP=$(echo "${line}" | awk '{print $7}')
            [[ "${STAT}" == "Running" ]] && COL="${GREEN}" || COL="${YELLOW}"
            printf "  ${COL}%-52s %-11s %-8s %-16s %-20s${RESET}\n" \
                "${NM}" "${RDY}" "${STAT}" "${PIP}" "${NS}"
        done
    fi
    echo ""

    # ── Project B37 migrated applications ─────────────────────────────────
    echo -e "${BOLD} PROJECT B37 APPLICATION LOCATIONS${RESET}"
    echo -e " ${THIN}"
    printf "  ${BOLD}%-24s %-40s %-9s %-6s %-20s${RESET}\n" \
        "APPLICATION" "POD NAME" "STATUS" "READY" "NODE (LOCATION)"
    echo "  $(printf '%.0s-' {1..110})"

    for dep in "${WORKLOADS[@]}"; do
        INFO=$(${KUBECTL} get pods -n "${NAMESPACE}" -l "app=${dep}" -o wide --no-headers 2>/dev/null \
            | head -1 || true)
        if [[ -z "${INFO}" ]]; then
            printf "  ${DIM}%-24s %-40s %-9s %-6s %-20s${RESET}\n" \
                "${dep}" "(not deployed)" "—" "—" "—"
            continue
        fi
        P_NAME=$(echo "${INFO}" | awk '{print $1}')
        P_READY=$(echo "${INFO}"| awk '{print $2}')
        P_STAT=$(echo "${INFO}" | awk '{print $3}')
        P_NODE=$(echo "${INFO}" | awk '{print $7}')

        if [[ "${P_NODE}" == "${MASTER_NODE}" ]]; then
            COL="${GREEN}"
            NODE_TAG="${P_NODE} ← MIGRATED"
        elif [[ "${P_NODE}" == "${VICTIM_NODE}" ]]; then
            COL="${YELLOW}"
            NODE_TAG="${P_NODE} (VICTIM — not migrated)"
        else
            COL="${CYAN}"
            NODE_TAG="${P_NODE}"
        fi

        printf "  ${COL}%-24s %-40s %-9s %-6s %-20s${RESET}\n" \
            "${dep}" "${P_NAME}" "${P_STAT}" "${P_READY}" "${NODE_TAG}"
    done
    echo ""

    # ── Application health checks on master ────────────────────────────────
    echo -e "${BOLD} APPLICATION HEALTH CHECKS (via Master NodePort)${RESET}"
    echo -e " ${THIN}"
    declare -A APP_PORTS=(
        [web-app]="30081"
        [monitoring-app]="30083"
        [attack-target]="30080"
    )
    for app in web-app monitoring-app attack-target; do
        PORT="${APP_PORTS[$app]}"
        URL_MASTER="http://${MASTER_IP}:${PORT}/healthz"
        URL_VICTIM="http://${VICTIM_IP}:${PORT}/healthz"

        RESP_M=$(curl -s --connect-timeout 2 --max-time 4 "${URL_MASTER}" 2>/dev/null || true)
        RESP_V=$(curl -s --connect-timeout 2 --max-time 4 "${URL_VICTIM}" 2>/dev/null || true)

        if echo "${RESP_M}" | grep -qE "healthy|ok|running" 2>/dev/null; then
            echo -e "  ${GREEN}✓ ${app}${RESET} responding at ${URL_MASTER} — ${GREEN}ON MASTER (migrated)${RESET}"
        elif echo "${RESP_V}" | grep -qE "healthy|ok|running" 2>/dev/null; then
            echo -e "  ${YELLOW}↩ ${app}${RESET} responding at ${URL_VICTIM} — ${YELLOW}STILL ON VICTIM${RESET}"
        else
            echo -e "  ${RED}✗ ${app}${RESET} — no response at master or victim (pod may be restarting)"
        fi
    done
    echo ""

    # ── Node resource usage ────────────────────────────────────────────────
    echo -e "${BOLD} NODE RESOURCE USAGE (Live)${RESET}"
    echo -e " ${THIN}"
    if ! ${KUBECTL} top nodes 2>/dev/null; then
        echo -e "  ${DIM}[!] metrics-server not available. Enable with: microk8s enable metrics-server${RESET}"
    fi
    echo ""

    # ── Migration history ─────────────────────────────────────────────────
    echo -e "${BOLD} RECENT MIGRATION HISTORY${RESET}"
    echo -e " ${THIN}"
    if [[ -f "${HISTORY_LOG}" ]]; then
        tail -10 "${HISTORY_LOG}" | sed 's/^/  /'
    else
        echo "  No history log found at ${HISTORY_LOG}"
    fi
    echo ""

    # ── Transferred files ─────────────────────────────────────────────────
    echo -e "${BOLD} TRANSFERRED FILES (migration_data/)${RESET}"
    echo -e " ${THIN}"
    echo -e "  ${DIM}Checkpoints:${RESET}"
    ls -lah "${BASE_DIR}/migration_data/checkpoints/" 2>/dev/null | tail -n +2 | sed 's/^/    /' \
        || echo "    (empty)"
    echo -e "  ${DIM}Transferred Files:${RESET}"
    ls -lah "${BASE_DIR}/migration_data/transferred_files/" 2>/dev/null | tail -n +2 | sed 's/^/    /' \
        || echo "    (empty)"
    echo ""

    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo -e " ${BOLD}./scripts/view_migrated_files.sh${RESET}  — inspect migrated application files"
    echo -e " ${BOLD}./scripts/compare_migration.sh${RESET}    — side-by-side before/after comparison"
    echo -e " ${BOLD}./scripts/migration_control.sh status${RESET} — full migration control panel"
    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo ""
}

# ── Main ──────────────────────────────────────────────────────────────────────
MODE="${1:-}"
if [[ "${MODE}" == "--watch" ]]; then
    echo "Watch mode active (Ctrl+C to stop)..."
    while true; do
        run_once
        sleep 5
    done
else
    run_once
fi
