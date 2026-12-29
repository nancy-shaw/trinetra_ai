#!/usr/bin/env bash
set -euo pipefail
# One-command launcher for offline .pcap replay mode (run from TRINETRA/network).
# Usage: API_URL=http://127.0.0.1:8000 ./capture/run_replay.sh [path/to/file.pcap]
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NETWORK_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
export API_URL="${API_URL:-http://127.0.0.1:8000}"
export API_MODE="${API_MODE:-trinetra}"
PCAP_FILE="${1:-capture/recordings/demo_backup.pcap}"
cd "$NETWORK_DIR"
exec python3 -m capture replay "$PCAP_FILE"
