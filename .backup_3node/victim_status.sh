#!/usr/bin/env bash
# ==============================================================================
# scripts/victim_status.sh — Victim Node Application Status Display
# Part of Project B37: AI Attack Detection & Automated Container Migration
#
# Purpose:
#   Shows live application status for pods running on the victim node vgst-04.
#   Run this from either the victim node or any node with cluster access.
#
# Usage:
#   ./scripts/victim_status.sh [--wide | --watch]
#   --wide   : show extra columns (container ID, image)
#   --watch  : refresh every 5 seconds (like watch -n5)
# ==============================================================================

set -euo pipefail

KUBECTL="microk8s kubectl"
VICTIM_NODE="${VICTIM_NODE:-vgst-04}"
VICTIM_IP="${VICTIM_IP:-172.17.15.183}"
NAMESPACE="${NAMESPACE:-default}"
WIDE="${1:-}"

# ANSI colours
RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
CYAN="\033[36m"
BOLD="\033[1m"
DIM="\033[2m"
RESET="\033[0m"

SEP="===================================================================="
THIN="--------------------------------------------------------------------"

timestamp() { date +"%Y-%m-%d %H:%M:%S"; }

run_once() {
    clear 2>/dev/null || true

    echo ""
    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo -e "${BOLD}${CYAN}            VICTIM NODE STATUS  —  Project B37${RESET}"
    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo -e " Snapshot at : $(timestamp)"
    echo ""

    # ── Node identity ──────────────────────────────────────────────────────
    echo -e "${BOLD} SYSTEM IDENTITY${RESET}"
    echo -e " ${THIN}"

    # Try to get hostname from cluster; fall back to env var
    NODE_STATUS=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null \
        || echo "Unknown")
    NODE_ROLE=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.metadata.labels.kubernetes\.io/role}' 2>/dev/null \
        || echo "worker")
    KERNEL=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.nodeInfo.kernelVersion}' 2>/dev/null || echo "N/A")
    OS_IMG=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.nodeInfo.osImage}' 2>/dev/null || echo "N/A")
    CONTAINER_RT=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.nodeInfo.containerRuntimeVersion}' 2>/dev/null || echo "N/A")
    KUBELET_VER=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.nodeInfo.kubeletVersion}' 2>/dev/null || echo "N/A")

    if [[ "${NODE_STATUS}" == "True" ]]; then
        STATUS_DISPLAY="${GREEN}READY${RESET}"
    else
        STATUS_DISPLAY="${RED}NOT READY${RESET}"
    fi

    echo -e "  Hostname           : ${BOLD}${VICTIM_NODE}${RESET}"
    echo -e "  IP Address         : ${VICTIM_IP}"
    echo -e "  Role               : Victim Worker Node"
    echo -e "  Kubernetes Status  : ${STATUS_DISPLAY}"
    echo -e "  Kubelet Version    : ${KUBELET_VER}"
    echo -e "  Container Runtime  : ${CONTAINER_RT}"
    echo -e "  OS                 : ${OS_IMG}"
    echo -e "  Kernel             : ${KERNEL}"
    echo ""

    # ── Node conditions ────────────────────────────────────────────────────
    echo -e "${BOLD} NODE CONDITIONS${RESET}"
    echo -e " ${THIN}"
    ${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{range .status.conditions[*]} {.type}{"\t"}{.status}{"\t"}{.message}{"\n"}{end}' \
        2>/dev/null | awk -F'\t' '{
            status=$2; msg=$3
            if (status=="True" && $1=="Ready") colour="\033[32m"
            else if (status=="False" && $1!="Ready") colour="\033[32m"
            else colour="\033[31m"
            printf "  %-22s %s%-6s\033[0m   %s\n", $1, colour, status, substr(msg,1,60)
        }' || echo "  (node conditions unavailable)"
    echo ""

    # ── Allocatable resources ──────────────────────────────────────────────
    echo -e "${BOLD} NODE RESOURCES (Allocatable)${RESET}"
    echo -e " ${THIN}"
    CPU_ALLOC=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.allocatable.cpu}' 2>/dev/null || echo "N/A")
    MEM_ALLOC=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.allocatable.memory}' 2>/dev/null || echo "N/A")
    PODS_ALLOC=$(${KUBECTL} get node "${VICTIM_NODE}" \
        -o jsonpath='{.status.allocatable.pods}' 2>/dev/null || echo "N/A")
    echo -e "  CPU         : ${CPU_ALLOC}"
    echo -e "  Memory      : ${MEM_ALLOC}"
    echo -e "  Max Pods    : ${PODS_ALLOC}"
    echo ""

    # ── Node resource usage (microk8s metrics-server) ──────────────────────
    echo -e "${BOLD} NODE RESOURCE USAGE (Live)${RESET}"
    echo -e " ${THIN}"
    if ${KUBECTL} top node "${VICTIM_NODE}" 2>/dev/null; then
        : # output printed inline
    else
        echo -e "  ${YELLOW}[!] metrics-server not available. Enable with: microk8s enable metrics-server${RESET}"
    fi
    echo ""

    # ── All pods on victim node ────────────────────────────────────────────
    echo -e "${BOLD} ALL PODS SCHEDULED ON ${VICTIM_NODE}${RESET}"
    echo -e " ${THIN}"
    POD_LINES=$(${KUBECTL} get pods -A -o wide --no-headers 2>/dev/null \
        | awk -v node="${VICTIM_NODE}" '$8 == node || $7 == node {print}' || true)

    if [[ -z "${POD_LINES}" ]]; then
        echo -e "  ${YELLOW}  No pods found on ${VICTIM_NODE}.${RESET}"
        echo -e "  ${DIM}  (Either no workloads are deployed, or the node was cordoned and pods evicted.)${RESET}"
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

    # ── Project B37 workloads detail ───────────────────────────────────────
    echo -e "${BOLD} PROJECT B37 APPLICATION DETAIL${RESET}"
    echo -e " ${THIN}"
    printf "  ${BOLD}%-24s %-40s %-9s %-6s %-18s %s${RESET}\n" \
        "APPLICATION" "POD NAME" "STATUS" "READY" "POD-IP" "NODE"
    echo "  $(printf '%.0s-' {1..120})"

    for dep in web-app background-worker data-processor monitoring-app attack-target; do
        # get pods for this deployment label
        INFO=$(${KUBECTL} get pods -n "${NAMESPACE}" -l "app=${dep}" -o wide --no-headers 2>/dev/null \
            | head -1 || true)
        if [[ -z "${INFO}" ]]; then
            printf "  ${YELLOW}%-24s %-40s %-9s %-6s %-18s %s${RESET}\n" \
                "${dep}" "(not deployed)" "—" "—" "—" "—"
            continue
        fi
        P_NAME=$(echo "${INFO}" | awk '{print $1}')
        P_READY=$(echo "${INFO}"| awk '{print $2}')
        P_STAT=$(echo "${INFO}" | awk '{print $3}')
        P_IP=$(echo "${INFO}"   | awk '{print $6}')
        P_NODE=$(echo "${INFO}" | awk '{print $7}')

        if [[ "${P_STAT}" == "Running" ]]; then COL="${GREEN}"; else COL="${YELLOW}"; fi

        [[ "${P_NODE}" == "${VICTIM_NODE}" ]] && NODE_TAG="${P_NODE} (VICTIM)" || NODE_TAG="${P_NODE}"
        printf "  ${COL}%-24s %-40s %-9s %-6s %-18s %s${RESET}\n" \
            "${dep}" "${P_NAME}" "${P_STAT}" "${P_READY}" "${P_IP}" "${NODE_TAG}"
    done
    echo ""

    # ── Application health checks ──────────────────────────────────────────
    echo -e "${BOLD} APPLICATION HEALTH ENDPOINTS${RESET}"
    echo -e " ${THIN}"
    declare -A APP_PORTS=(
        [web-app]="30081"
        [monitoring-app]="30083"
        [attack-target]="30080"
    )
    for app in web-app monitoring-app attack-target; do
        PORT="${APP_PORTS[$app]}"
        URL="http://${VICTIM_IP}:${PORT}/healthz"
        RESP=$(curl -s --connect-timeout 3 --max-time 5 "${URL}" 2>/dev/null || true)
        if echo "${RESP}" | grep -q "healthy\|ok\|running" 2>/dev/null; then
            echo -e "  ${GREEN}✓${RESET}  ${app} (${URL}) — ${GREEN}Healthy${RESET}"
        elif [[ -n "${RESP}" ]]; then
            echo -e "  ${YELLOW}?${RESET}  ${app} (${URL}) — Responded (non-standard): ${RESP:0:60}"
        else
            echo -e "  ${RED}✗${RESET}  ${app} (${URL}) — ${RED}No response (pod may be on master or not running)${RESET}"
        fi
    done
    echo ""

    # ── Pod resource usage ─────────────────────────────────────────────────
    echo -e "${BOLD} POD RESOURCE USAGE (Live)${RESET}"
    echo -e " ${THIN}"
    if ${KUBECTL} top pods -A --containers 2>/dev/null \
        | awk -v node="${VICTIM_NODE}" 'NR==1{print "  "$0} NR>1{print}' \
        | grep -E "^  NAME|${NAMESPACE}" | head -20; then
        :
    else
        echo -e "  ${YELLOW}[!] Pod metrics unavailable (metrics-server may not be enabled).${RESET}"
        echo -e "  ${DIM}  Enable: microk8s enable metrics-server${RESET}"
    fi
    echo ""

    # ── Migration status ───────────────────────────────────────────────────
    echo -e "${BOLD} CURRENT MIGRATION STATE${RESET}"
    echo -e " ${THIN}"
    BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    STATE_FILE="${BASE_DIR}/migration_data/migration_history/migration_state.json"
    if [[ -f "${STATE_FILE}" ]]; then
        STATUS_VAL=$(python3 -c "import json; d=json.load(open('${STATE_FILE}')); print(d.get('status','UNKNOWN'))" 2>/dev/null || echo "UNKNOWN")
        ACTIVE_NODE=$(python3 -c "import json; d=json.load(open('${STATE_FILE}')); print(d.get('active_node','?'))" 2>/dev/null || echo "?")
        echo -e "  Migration Status : ${BOLD}${STATUS_VAL}${RESET}"
        echo -e "  Active Node      : ${ACTIVE_NODE}"
        echo -e "  State File       : ${STATE_FILE}"
    else
        echo "  No migration state file found."
    fi
    echo ""

    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo -e " Run ${BOLD}./scripts/view_victim_files.sh${RESET} to inspect application file contents"
    echo -e " Run ${BOLD}./scripts/migration_control.sh status${RESET} for full migration overview"
    echo -e "${BOLD}${CYAN}${SEP}${RESET}"
    echo ""
}

# ── Main: single run or watch mode ────────────────────────────────────────────
if [[ "${WIDE}" == "--watch" ]]; then
    echo "Starting watch mode (Ctrl+C to stop)..."
    while true; do
        run_once
        sleep 5
    done
else
    run_once
fi
