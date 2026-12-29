#!/usr/bin/env bash
set -euo pipefail
# One-command launcher for live packet capture mode (run from TRINETRA/network).
# Usage: API_URL=http://127.0.0.1:8000 ./capture/run_live.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NETWORK_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
export API_URL="${API_URL:-http://127.0.0.1:8000}"
export API_MODE="${API_MODE:-trinetra}"
cd "$NETWORK_DIR"
exec sudo -E env PATH="$PATH" python3 -m capture live "$@"
