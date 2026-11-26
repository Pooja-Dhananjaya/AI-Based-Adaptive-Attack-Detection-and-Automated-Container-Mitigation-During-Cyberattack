#!/usr/bin/env bash
# ==============================================================================
# Script: packet_capture.sh
# Purpose: Step 3 & Step 5 - Packet Capture using tcpdump on pod interface
# Usage:
#   ./attacks/packet_capture.sh [DURATION_SECONDS] [POD_NAME]
# ==============================================================================

set -euo pipefail

DURATION="${1:-30}"
POD_NAME="${2:-}"
OUTPUT_DIR="ml/data"
OUTPUT_PCAP="${OUTPUT_DIR}/output.pcap"

KUBECTL="kubectl"
if command -v microk8s &>/dev/null; then
    KUBECTL="microk8s kubectl"
fi

mkdir -p "${OUTPUT_DIR}"

# 1. Discover Pod Name if not provided
if [[ -z "${POD_NAME}" ]]; then
    echo "[*] Detecting bucketlist pod..."
    POD_NAME=$(${KUBECTL} get pods -l app=bucketlist -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
    if [[ -z "${POD_NAME}" ]]; then
        echo "[x] Error: No running pod found with label app=bucketlist."
        echo "    Please specify POD_NAME manually: ./attacks/packet_capture.sh <duration> <pod_name>"
        exit 1
    fi
fi

echo "=========================================================="
echo " [!] Starting Network Packet Capture (tcpdump)"
echo " Target Pod : ${POD_NAME}"
echo " Duration   : ${DURATION}s"
echo " Destination: ${OUTPUT_PCAP}"
echo "=========================================================="

echo "[*] Launching tcpdump inside pod ${POD_NAME} for ${DURATION} seconds..."
# Run tcpdump inside the container and terminate after DURATION
${KUBECTL} exec -i "${POD_NAME}" -- timeout "${DURATION}" tcpdump -i eth0 -w /output.pcap || true

echo "[*] Copying output.pcap from pod to local disk..."
${KUBECTL} cp "${POD_NAME}:/output.pcap" "${OUTPUT_PCAP}"

if [[ -f "${OUTPUT_PCAP}" ]]; then
    FILE_SIZE=$(stat -c%s "${OUTPUT_PCAP}" 2>/dev/null || stat -f%z "${OUTPUT_PCAP}" 2>/dev/null || wc -c < "${OUTPUT_PCAP}")
    echo "[+] Packet capture successfully saved: ${OUTPUT_PCAP} (${FILE_SIZE} bytes)"
    echo "[*] Next step: Convert to CSV using: python3 ml/pcap_to_csv.py"
else
    echo "[x] Error: ${OUTPUT_PCAP} not found or copy failed."
    exit 1
fi
