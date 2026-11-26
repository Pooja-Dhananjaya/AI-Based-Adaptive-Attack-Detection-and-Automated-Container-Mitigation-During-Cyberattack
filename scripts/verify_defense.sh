#!/usr/bin/env bash
# ==============================================================================
# Script: verify_defense.sh
# Purpose: Step 10 Verification - Test that Rate Limiting blocks flood requests
# ==============================================================================

set -euo pipefail

TARGET_URL="${1:-http://127.0.0.1:30080}"
TOTAL_REQUESTS=15

echo "=========================================================="
echo " [Defense Verification] Testing Rate Limiting on ${TARGET_URL}"
echo " Expected: Requests 1-10 -> HTTP 200, Requests 11+ -> HTTP 429"
echo "=========================================================="

success_200=0
rate_limited_429=0
other_codes=0

for i in $(seq 1 "${TOTAL_REQUESTS}"); do
    status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "${TARGET_URL}/" || echo "failed")
    echo " Request #${i}: HTTP ${status}"
    if [[ "${status}" == "200" ]]; then
        success_200=$((success_200 + 1))
    elif [[ "${status}" == "429" ]]; then
        rate_limited_429=$((rate_limited_429 + 1))
    else
        other_codes=$((other_codes + 1))
    fi
    sleep 0.1
done

echo "=========================================================="
echo " Summary Results:"
echo " • HTTP 200 (Allowed)      : ${success_200}"
echo " • HTTP 429 (Rate Limited) : ${rate_limited_429}"
echo " • Other / Errors          : ${other_codes}"

if [[ "${rate_limited_429}" -gt 0 ]]; then
    echo "[✓] SUCCESS: Mitigation policy actively throttling excess attack requests!"
else
    echo "[!] NOTICE: No 429 status received. Check if upgraded image is deployed."
fi
echo "=========================================================="
