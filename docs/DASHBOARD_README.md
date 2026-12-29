# TRINETRA dashboard and API

SOC dashboard, REST API and incident response module for the TRINETRA NIDS.
**Blocking is simulated:** it only changes database records.

## Requirements
Windows, Git, Python 3.11 or 3.12, Node.js LTS.

## First-time setup (PowerShell, from the project root)
```powershell
cd backend
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cd ..\frontend
npm install
```

## Run (two terminals)
```powershell
cd backend
.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload
```
```powershell
cd frontend
npm run dev
```
Dashboard: http://localhost:5173. API reference: http://127.0.0.1:8000/docs.

## Test
In `backend` (virtual environment active): `python -m pytest -q`
In `frontend`: `npm test` and `npm run build`

## Data
Sample data is loaded into an empty database and labelled `simulated`.
To reset, stop the backend and delete `backend/trinetra.db`.
For live data, see [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md).

## Manual checklist
- [ ] Overview shows 7 devices and 5 active alerts after a reset
- [ ] Topology shows device details on selection
- [ ] Alert search and both filters work
- [ ] A report can be created from an alert
- [ ] Approve needs a reason and a confirmation
- [ ] Reject leaves the device status unchanged
- [ ] Response history lists each decision
- [ ] Stopping the backend shows an error on the Overview

## Demo (about 3 minutes)
1. Overview: device risk levels and active alerts. Say the data is simulated.
2. Topology: select `sim-unknown` and show its ARP spoofing and port scan alerts.
3. Alerts: filter by critical, view the alert, create the report.
4. Explain that the system recommends and a person decides. Enter a reason and approve.
5. Show the response history, then the dashed outline on the map.

## Limitations
No login or authentication, local use only, rule-based report templates,
and no real network blocking.
