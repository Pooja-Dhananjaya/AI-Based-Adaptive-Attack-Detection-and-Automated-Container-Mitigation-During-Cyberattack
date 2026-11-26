#!/usr/bin/env bash
# ==============================================================================
# scripts/packet_capture.sh — Network Traffic Capture using TCPDump
# Part of Project B37: AI-Based Attack Detection & Automated Container Migration
#
# Usage:
#   ./scripts/packet_capture.sh [start | stop | capture | tag-attack | status]
#   ./scripts/packet_capture.sh capture [DURATION_SEC] [INTERFACE]
#   ./scripts/packet_capture.sh tag-attack [ATTACK_ID] [OPTIONAL_PCAP]
# ==============================================================================

set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ATTACK_DATA_DIR="${BASE_DIR}/attack_data"
PCAP_DIR="${ATTACK_DATA_DIR}/pcaps"
NORMAL_DIR="${ATTACK_DATA_DIR}/normal"
DETECTED_DIR="${ATTACK_DATA_DIR}/detected_attacks"
PROCESSED_DIR="${ATTACK_DATA_DIR}/processed_data"
LOG_DIR="${BASE_DIR}/logs"
PID_FILE="/tmp/b37_tcpdump_capture.pid"

mkdir -p "${PCAP_DIR}" "${NORMAL_DIR}" "${DETECTED_DIR}" "${PROCESSED_DIR}" "${LOG_DIR}"

MODE="${1:-capture}"
DURATION="${2:-30}"
INTERFACE="${3:-any}"
TARGET_IP="172.17.15.183"

run_tcpdump() {
    local outfile="$1"
    local duration="$2"
    local filter="${3:-}"

    echo "[*] Capturing packets on interface '${INTERFACE}' for ${duration}s..."
    echo "[*] Destination PCAP: ${outfile}"

    # Use Docker container if tcpdump image exists, else fallback to host tcpdump
    if docker image inspect localhost:32000/b37-tcpdump:v1 &>/dev/null; then
        docker run --rm --net=host --privileged \
            -v "${ATTACK_DATA_DIR}:/captures" \
            localhost:32000/b37-tcpdump:v1 \
            timeout "${duration}" tcpdump -i "${INTERFACE}" -w "/captures/pcaps/$(basename "${outfile}")" \
            -s 0 ${filter} 2>/dev/null || true
    elif command -v tcpdump &>/dev/null; then
        timeout "${duration}" tcpdump -i "${INTERFACE}" -w "${outfile}" -s 0 ${filter} 2>/dev/null || true
    else
        echo "[!] Neither Docker nor local tcpdump available."
        return 1
    fi

    if [[ -f "${outfile}" && -s "${outfile}" ]]; then
        local size
        size=$(stat -c%s "${outfile}" 2>/dev/null || wc -c < "${outfile}")
        echo "[✓] Packet capture saved: ${outfile} (${size} bytes)"
        return 0
    else
        echo "[!] Capture file empty or failed."
        return 1
    fi
}

case "${MODE}" in
    capture)
        TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
        OUTFILE="${PCAP_DIR}/capture_${TIMESTAMP}.pcap"
        run_tcpdump "${OUTFILE}" "${DURATION}" ""
        
        # Also copy to normal directory if baseline capture
        cp "${OUTFILE}" "${NORMAL_DIR}/normal_${TIMESTAMP}.pcap" 2>/dev/null || true
        
        # Convert to CSV features
        CSV_OUT="${PROCESSED_DIR}/features_${TIMESTAMP}.csv"
        echo "[*] Converting capture to CSV feature matrix: ${CSV_OUT}"
        python3 "${BASE_DIR}/ml/pcap_to_csv.py" "${OUTFILE}" "${CSV_OUT}" 2>/dev/null || true
        cp "${CSV_OUT}" "${BASE_DIR}/ml/data/trimed_set.csv" 2>/dev/null || true
        echo "[✓] Updated ml/data/trimed_set.csv with captured telemetry."
        ;;

    start)
        if [[ -f "${PID_FILE}" ]] && kill -0 "$(cat "${PID_FILE}")" 2>/dev/null; then
            echo "[*] Background tcpdump is already running (PID: $(cat "${PID_FILE}"))."
            exit 0
        fi
        TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
        OUTFILE="${PCAP_DIR}/capture_${TIMESTAMP}.pcap"
        echo "[*] Starting background rotating packet capture..."

        if command -v docker &>/dev/null && docker image inspect localhost:32000/b37-tcpdump:v1 &>/dev/null 2>&1; then
            # Docker path: rotate every 60s, keep 5 files
            echo "[*] Using Docker container for capture (rotating every 60s)."
            nohup docker run --rm --name b37-tcpdump-daemon --net=host --privileged \
                -v "${ATTACK_DATA_DIR}:/captures" \
                localhost:32000/b37-tcpdump:v1 \
                tcpdump -i "${INTERFACE}" -G 60 -W 5 -w "/captures/pcaps/rotating_%Y%m%d_%H%M%S.pcap" \
                > "${LOG_DIR}/tcpdump.log" 2>&1 &
            echo $! > "${PID_FILE}"
            echo "[✓] Docker capture daemon started (PID: $!). Log: ${LOG_DIR}/tcpdump.log"
        elif command -v tcpdump &>/dev/null; then
            # Fallback: host tcpdump with -C (file-size rotation, 10MB per file, keep 5)
            echo "[*] Docker not available — using host tcpdump with file-size rotation (-C 10 -W 5)."
            nohup tcpdump -i "${INTERFACE}" -C 10 -W 5 \
                -w "${PCAP_DIR}/rotating.pcap" \
                > "${LOG_DIR}/tcpdump.log" 2>&1 &
            echo $! > "${PID_FILE}"
            echo "[✓] Host tcpdump daemon started (PID: $!). Log: ${LOG_DIR}/tcpdump.log"
        else
            echo "[!] Neither Docker nor host tcpdump is available. Cannot start capture."
            exit 1
        fi
        ;;

    stop)
        if [[ -f "${PID_FILE}" ]]; then
            PID=$(cat "${PID_FILE}")
            kill "${PID}" 2>/dev/null || true
            rm -f "${PID_FILE}"
        fi
        docker kill b37-tcpdump-daemon 2>/dev/null || true
        echo "[✓] Packet capture stopped."
        ;;

    tag-attack)
        ATTACK_ID="${2:-ATTACK_$(date +%s)}"
        SRC_PCAP="${3:-}"
        TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
        TARGET_FILE="${DETECTED_DIR}/${ATTACK_ID}_${TIMESTAMP}.pcap"

        if [[ -z "${SRC_PCAP}" ]]; then
            # Grab latest pcap from pcaps directory
            SRC_PCAP=$(ls -t "${PCAP_DIR}"/*.pcap 2>/dev/null | head -1 || true)
        fi

        if [[ -n "${SRC_PCAP}" && -f "${SRC_PCAP}" ]]; then
            cp "${SRC_PCAP}" "${TARGET_FILE}"
            echo "[✓] Attack traffic preserved at: ${TARGET_FILE}"
            
            # Extract features for ML model
            CSV_ATTACK="${PROCESSED_DIR}/${ATTACK_ID}_features.csv"
            python3 "${BASE_DIR}/ml/pcap_to_csv.py" "${TARGET_FILE}" "${CSV_ATTACK}" 2>/dev/null || true
            echo "[✓] Attack features extracted to: ${CSV_ATTACK}"
        else
            echo "[!] No recent PCAP found to tag."
        fi
        ;;

    status)
        echo "=========================================================="
        echo " [TCPDump Packet Capture Status]"
        echo "=========================================================="
        # Check Docker container first (if docker available)
        if command -v docker &>/dev/null && docker ps 2>/dev/null | grep -q b37-tcpdump-daemon; then
            echo " Daemon Status    : RUNNING (Docker container: b37-tcpdump-daemon)"
        elif [[ -f "${PID_FILE}" ]] && kill -0 "$(cat "${PID_FILE}")" 2>/dev/null; then
            echo " Daemon Status    : RUNNING (host tcpdump PID: $(cat "${PID_FILE}"))"
        else
            echo " Daemon Status    : STOPPED"
            if [[ -f "${PID_FILE}" ]]; then
                echo "                   (stale PID file found — removing)"
                rm -f "${PID_FILE}"
            fi
        fi
        echo " Captured PCAPs   : $(ls -1 "${PCAP_DIR}"/*.pcap 2>/dev/null | wc -l) files"
        echo " Detected Attacks : $(ls -1 "${DETECTED_DIR}"/*.pcap 2>/dev/null | wc -l) files"
        echo " Processed CSVs   : $(ls -1 "${PROCESSED_DIR}"/*.csv 2>/dev/null | wc -l) files"
        echo "=========================================================="
        ;;

    *)
        echo "Usage: $0 [start | stop | capture | tag-attack | status]"
        exit 1
        ;;
esac
