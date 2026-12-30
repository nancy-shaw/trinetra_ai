# TRINETRA
### Network Intrusion Detection and Human-Approved Response System

**We explain the threat. You decide the block.**

TRINETRA is a prototype Network Intrusion Detection System (NIDS) designed to monitor network activity, identify suspicious behaviour, explain detected threats and support human-approved security responses.

It combines rule-based detection, machine learning and a centralised web dashboard to make network threat monitoring more understandable and accountable.

## Live Demo

- **Frontend:** https://trinetraai-jmtn.onrender.com
- **Backend API:** https://trinetra-backend-aq0w.onrender.com
- **API Health:** https://trinetra-backend-aq0w.onrender.com/api/health

## Key Features

- Network device discovery and visualisation.
- Network traffic metadata analysis.
- Rule-based threat detection.
- ML-based anomaly detection using Isolation Forest.
- SYN Flood and Large Upload detection.
- Device risk classification and threat scoring.
- MITRE ATT&CK technique mapping.
- Security alerts and incident reports.
- Human-approved simulated device blocking.
- Response logs with decision reasons and timestamps.

## System Architecture

TRINETRA consists of four major modules:

1. **Network Capture:** Collects network metadata and identifies devices and suspicious network activity.
2. **Detection Engine:** Applies detection rules and machine learning to identify potential threats.
3. **Backend API:** Processes alerts, manages devices and incidents, and records response decisions.
4. **Dashboard:** Displays network information, alerts, incidents and response history.

## Technology Stack

| Module | Technologies |
|---|---|
| Capture | Python, Scapy |
| Detection | Python, Pandas, NumPy, Scikit-learn |
| Machine Learning | Isolation Forest |
| Backend | FastAPI, Pydantic, SQLAlchemy |
| Database | SQLite |
| Frontend | React, Vite, JavaScript |
| Styling | Tailwind CSS |
| Visualisation | Cytoscape.js, Recharts |
| Testing | Pytest, Vitest |

## Detection Pipeline

The detection engine processes network traffic through:

1. Traffic preprocessing and cleaning.
2. Flow-level and time-window feature extraction.
3. Rule-based detection.
4. Isolation Forest-based anomaly detection.
5. Threat scoring and risk classification.
6. Alert generation and backend integration.

## Human-in-the-Loop Response

TRINETRA does not automatically disconnect devices.

A security handler reviews an incident and approves or rejects the proposed response.

When approved, the device status changes to `simulated_blocked` in the application database. The decision and reason are stored in the response log.

This prototype does not perform actual firewall-level network blocking.

## Installation and Local Setup

### Prerequisites

- Python 3.11+
- Node.js
- npm
- Git

### Clone the repository

```bash
git clone https://github.com/nancy-shaw/trinetra_ai.git
cd trinetra_ai
```

### Backend setup

```bash
python -m venv .venv
```

Activate the environment and install dependencies:

```bash
pip install -r backend/requirements.txt
```

Start the backend:

```bash
uvicorn backend.app.main:app --reload
```

Backend health endpoint:

`http://127.0.0.1:8000/api/health`

### Frontend setup

```bash
cd frontend
npm install
npm run dev
```

Open:

`http://localhost:5173`

## Safety and Privacy

- The system focuses on network traffic metadata.
- Testing uses simulated or authorised network data.
- Device blocking is simulated.
- Human approval is required before a simulated response is recorded.

## Future Scope

- User authentication and role-based access.
- Email notifications.
- Improved false-positive evaluation.
- Additional detection rules.
- Real firewall integration with explicit human approval.
- Multi-site network monitoring.

## Team Contributions

TRINETRA was developed collaboratively across network capture, ML detection, backend and dashboard modules.

## Project Status

TRINETRA is a working prototype with deployed frontend and backend services.
