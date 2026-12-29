# TRINETRA — Network & Data Module (`network/capture`)

Complete Network and Data module for **TRINETRA** (`nancy-shaw/TRINETRA`, branch `feature/network-data`).

What's included:
- **Scoped ARP device discovery** (`discovery.py`)
- **Live Scapy packet capture** with 5-second summaries and zero message payloads (`pipeline.py`, `aggregator.py`)
- **Detection rules** (`rules.py`): **Port Scan** (`T1046`, medium) & **ARP Spoofing** (`T1557.002`, high) with 10s cooldown and `trusted_devices` never exempt from spoofing checks
- **Direct TRINETRA backend adapter** (`trinetra_adapter.py`) matching Vidhi's exact `/api/ingest/devices`, `/api/ingest/connections`, and `/api/ingest/alerts` contracts (plus `legacy` compact contract option)
- **Nancy ML CSV exporter** (`export_csv.py`) exporting `.pcap` recordings into Nancy's exact 14-column `detection/src/trinetra_detection/preprocessing.py` schema
- **Offline `.pcap` recordings & replay mode** (`recordings/normal_traffic.pcap`, `synthetic_arp_spoof.pcap`, `demo_backup.pcap`)
- **Standalone mock API** (`mock_api.py`) supporting both `trinetra` and `legacy` modes
- **Sample JSON payloads** (`sample_data/`), **2-minute video script** (`VIDEO_SCRIPT.md`), and **`pytest` suite** (`tests/`)

---

## 1. Install Dependencies
Run from inside `TRINETRA/network/`:
```bash
python3 -m pip install -r capture/requirements.txt
```
*(Windows: also install [Npcap](https://npcap.com/) with "WinPcap API-compatible Mode" checked.)*

---

## 2. Run With Vidhi's Real TRINETRA Backend & Dashboard

### Terminal 1 — Vidhi's backend (LIVE mode, fresh DB)
From `TRINETRA/backend/` (on branch `feature/dashboard-api` or after merging):
```bash
# macOS / Linux
rm -f trinetra.db
TRINETRA_MOCK=false python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
```powershell
# Windows PowerShell
Remove-Item -ErrorAction SilentlyContinue trinetra.db
$env:TRINETRA_MOCK="false"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Terminal 2 — Vidhi's frontend dashboard
From `TRINETRA/frontend/`:
```bash
npm install
npm run dev
```
Open `http://localhost:5173`.

### Terminal 3 — Tushita's Network & Data module (from `TRINETRA/network/`)
**Option A — Replay demo (no hotspot needed!):**
```bash
API_URL=http://127.0.0.1:8000 ./capture/run_replay.sh capture/recordings/demo_backup.pcap
```
*(Windows: `$env:API_URL="http://127.0.0.1:8000"; python -m capture replay capture/recordings/demo_backup.pcap`)*

**Option B — Live capture on your laptop hotspot:**
```bash
API_URL=http://127.0.0.1:8000 ./capture/run_live.sh
```
*(Windows PowerShell as Administrator: `$env:API_URL="http://127.0.0.1:8000"; python -m capture live`)*

---

## 3. Test Alone (Without Teammates' Files)
```bash
# From TRINETRA/network/
# Terminal 1 — mock API (accepts BOTH TRINETRA /api/ingest/* and legacy /devices,/traffic,/alerts)
python3 -m capture mock-api --port 8000

# Terminal 2 — replay demo recording
./capture/run_replay.sh capture/recordings/demo_backup.pcap
```
Check `http://127.0.0.1:8000/api/devices` and `http://127.0.0.1:8000/api/alerts`.

---

## 4. Export CSV for Nancy (ML & Detection)
Generates the **20-column common traffic CSV contract** (includes all 14 columns required by Nancy's current `detection/src/trinetra_detection/preprocessing.py` plus `syn_count`, `ack_count`, `connection_count`, `unique_destination_ports`, `unique_destination_ips`, and `failed_connection_count`):
```bash
# From TRINETRA/network/
python3 -m capture export-csv capture/recordings/demo_backup.pcap -o exports/demo_for_nancy.csv
```
Non-observable fields are left empty (`null`) instead of estimated (e.g., `syn_count`/`ack_count` on non-TCP flows and `failed_connection_count`). Missing ARP/ICMP ports stay `0` and normal `attack_type` stays `"none"` so Nancy's current `clean_traffic_data()` and tests do not drop rows.

---

## 5. Run Tests
```bash
# From TRINETRA/network/
python3 -m pytest capture/tests -v
```

---

## 6. Two API Modes (`capture/config.yaml` or `API_MODE` env var)
- `api_mode: "trinetra"` **(default)** — plugs directly into Vidhi's backend:
  - `POST /api/ingest/devices` (list) — auto-registers every referenced IP first so HTTP `422` never happens
  - `POST /api/ingest/connections` (list) — unique `(source_ip, target_ip, protocol)` edges for the network map
  - `POST /api/ingest/alerts` (list) — `external_id` prefix `"net-"`, `detection_source: "network-data"`, `"Port Scan"` (`0.65`, `T1046`), `"ARP Spoofing"` (`0.90`, `T1557.002`)
- `api_mode: "legacy"` — compact standalone contract (`POST /devices`, `POST /traffic`, `POST /alerts`).

Override anytime via CLI or env:
```bash
python3 -m capture replay capture/recordings/demo_backup.pcap --api-mode legacy
```

---

## 7. Simple Explanation of Both Rules (For Judges)
- **Port Scan (`Port Scan` | Medium | MITRE `T1046`):** Attackers probe many ports to discover open services before attacking. Our detector uses a 10-second sliding window and alerts when one device probes **20+ distinct ports** on the same target. Normal browsing and downloads don't trigger false alarms because normal server replies to high ephemeral ports are ignored.
- **ARP Spoofing (`ARP Spoofing` | High | MITRE `T1557.002`):** ARP maps IP addresses to hardware MAC addresses on a local network. Our rule remembers each IP's MAC and immediately raises a high-severity alert if an IP changes MAC or if any device — **even a trusted one** — claims to be the hotspot gateway.

Both rules share a **10-second cooldown** per `(type, offending MAC, target IP)` to prevent alert spam.
