#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://localhost:8000}"
echo "Checking liveness at ${BASE_URL}/api/v1/health/live ..."
curl -fsS "${BASE_URL}/api/v1/health/live"
echo ""
echo "Checking readiness at ${BASE_URL}/api/v1/health/ready ..."
curl -fsS "${BASE_URL}/api/v1/health/ready"
echo ""
echo "Health checks passed."
