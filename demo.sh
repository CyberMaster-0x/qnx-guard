#!/usr/bin/env bash
# QNX Guard demo: scan the vulnerable example, then the safe rewrite.
set -u
cd "$(dirname "$0")"

echo "=== 1. Scan the deliberately vulnerable QNX sensor server ==="
python3 -m qnx_guard scan examples/vulnerable_app
echo
echo "=== 2. Generate the full HTML report ==="
python3 -m qnx_guard report examples/vulnerable_app --format html --output report.html
echo
echo "=== 3. Scan the safe rewrite of the same server ==="
python3 -m qnx_guard scan examples/safe_app
echo
echo "=== 4. CI gate: fail the build on high severity findings ==="
python3 -m qnx_guard scan examples/vulnerable_app --fail-on high
echo "Exit code: $? (1 means the CI gate correctly blocked this code)"
