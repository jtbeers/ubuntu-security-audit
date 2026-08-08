#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== Running Ubuntu Security Auditor ==="
python3 "${SCRIPT_DIR}/audit.py" --html "${SCRIPT_DIR}/security_report.html" "$@"
