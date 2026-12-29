# TRINETRA API

Interactive reference with full schemas: `http://127.0.0.1:8000/docs`. Times are UTC.

| Method | Path | Purpose |
|---|---|---|
| GET | /api/health | Server check |
| GET | /api/dashboard/stats | Counts, threat distribution, recent alerts |
| GET | /api/devices, /api/devices/{id} | Devices |
| GET | /api/topology | Nodes and edges |
| GET | /api/alerts?severity=&status=&search= | List and filter |
| GET | /api/alerts/{id} | Alert detail |
| PATCH | /api/alerts/{id}/review | Mark reviewed |
| POST | /api/alerts/{id}/incident | Create or fetch report |
| GET | /api/incidents, /api/incidents/{id} | Reports |
| POST | /api/incidents/{id}/approve, /reject | Body `{"reason": "..."}`; simulation only |
| GET | /api/response-actions | Decision history |
| POST | /api/ingest/devices, /connections, /alerts | See INTEGRATION_GUIDE.md |

The API has no authentication. Run it on your own computer only (the default).
