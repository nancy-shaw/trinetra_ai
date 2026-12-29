# TRINETRA integration guide

Base URL: `http://127.0.0.1:8000`. Every ingest request is a JSON **list**.

For real data: stop the server, delete `backend/trinetra.db`, then in PowerShell run
`$env:TRINETRA_MOCK="false"` and start the server.

Order: devices first, then connections and alerts.

## Network module (Tushita)
`POST /api/ingest/devices` (`ip_address` required)
```json
[{"ip_address":"10.0.0.5","mac_address":"AA:BB:CC:DD:EE:FF","hostname":"lab-pc","device_type":"workstation"}]
```
`POST /api/ingest/connections`
```json
[{"source_ip":"10.0.0.5","target_ip":"10.0.0.1","protocol":"TCP"}]
```
Send port scan and ARP spoofing alerts to `/api/ingest/alerts` with `detection_source: "network-data"`.

## ML module (Nancy)
`POST /api/ingest/alerts`
```json
[{"external_id":"ml-0001","device_ip":"10.0.0.5","category":"Password Guessing",
  "severity":"high","detection_source":"ml-detection","mitre_technique":"T1110.001",
  "threat_score":0.91,"detected_at":"2026-12-28T10:30:00Z"}]
```
- `severity`: low, medium, high, critical. `threat_score`: 0 to 1.
- `external_id` must be unique across both modules (use prefixes `ml-` and `net-`); repeats are skipped.
- Category names with tailored reports: Password Guessing, SYN Flood, Large Upload, Port Scan, ARP Spoofing.

## Errors
`422` invalid data or unknown device, `409` live data clashes with a simulated device.
A failed request saves nothing from that batch.
