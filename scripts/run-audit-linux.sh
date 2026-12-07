#!/usr/bin/env bash
set -euo pipefail
OUT_DIR="${1:-/var/log/winlin-audit}"
mkdir -p "$OUT_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
python3 -m winlin_audit --format json --output "$OUT_DIR/audit-$STAMP.json"
