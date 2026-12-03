# AuditTrail

Tamper-proof audit log service with a focus on security. Customer applications send
security events (logins, role changes, …) to AuditTrail. The events are stored append-only,
analysed for attacks, and shown in a dashboard to the customer's security admins.

Angular frontend + FastAPI backend, served together as one container on Azure Container Apps.
See [ARCHITECTURE.md](ARCHITECTURE.md), [docs/DATABASE.md](docs/DATABASE.md),
[docs/SECURITY.md](docs/SECURITY.md) and [docs/AZURE_MONITOR_WEBHOOK.md](docs/AZURE_MONITOR_WEBHOOK.md).

## How it works

1. A customer application sends an event with its API key to `POST /v1/ingest`.
2. The event is stored in PostgreSQL. Updates and deletes are blocked by a trigger and by
   the app's database role.
3. Our rules detect repeated login failures and possible account takeovers and create alerts.
4. A copy goes to Azure Log Analytics. Azure Monitor KQL alert rules analyse it independently
   and send their alerts back via webhook (`cloud_alerts`).
5. Admins sign in with Microsoft Entra ID (app role `Admin`) and use the dashboard: list and
   inspect events and alerts, resolve alerts, upload JSONL/CSV files, revoke API keys.

| Method | Path | Access | Purpose |
| --- | --- | --- | --- |
| GET | `/health`, `/health/ready` | public | Liveness / readiness (database, Log Analytics) |
| GET | `/api/auth/config` | public | Public settings for the Microsoft login |
| POST | `/api/auth/login`, `/api/auth/logout` | Microsoft token / session | Start / end session |
| GET | `/api/auth/session` | session | Who is signed in? |
| POST | `/v1/ingest` | API key | Send one event |
| GET | `/v1/events`, `/v1/events/{id}` | Admin | List / read events |
| GET, PATCH | `/v1/alerts`, `/v1/alerts/{id}` | Admin | List / read / resolve alerts |
| GET | `/v1/applications`, `/v1/api-keys` | Admin | Registered applications and keys (no secrets) |
| POST | `/v1/api-keys/{key_id}/revoke` | Admin | Revoke a key |
| POST | `/v1/uploads` | Admin | Upload events as JSONL or CSV |
| GET | `/v1/cloud-alerts` | Admin | Alerts raised by Azure Monitor |
| POST | `/v1/integrations/azure-monitor` | webhook token | Azure Monitor action group |

## Run locally

You need Python 3.13, Node.js 22 and Docker (for the local database).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements-dev.txt
cp .env.example .env              # then set your own local POSTGRES_PASSWORD
set -a; source .env; set +a
docker compose up -d db
python -m backend.migrate
python -m backend.admin register --app "Demo Shop" --source auth-service --env dev   # prints an API key once
uvicorn backend.main:app --reload --port 8000
```

In a second terminal: `cd frontend && npm ci && npm start`, then open http://localhost:4200.
`demo/fake_shop.py` sends normal logins and a brute-force attack to the API.

## Test

```bash
TEST_DATABASE_URL=postgresql://audittrail:<password>@127.0.0.1:5432/postgres python -m pytest backend/test -q
cd frontend && npm test
```

Without `TEST_DATABASE_URL` the PostgreSQL tests are skipped.

## Deploy and operate

Every push to `main` runs [container-deploy](.github/workflows/container-deploy.yml):
backend tests (with PostgreSQL) and frontend tests → Docker build → push to Azure Container
Registry → new revision of the Container App `audittrail-api`. GitHub logs in to Azure with OIDC,
so no Azure secret is stored in the repository.

- Database: Azure Database for PostgreSQL (Entra authentication only); the app connects with
  its managed identity (`DB_AUTH=managed-identity`).
- Monitoring, alert rules, action group and budget: `infra/log-analytics.bicep`.
- Logs: Log Analytics (`ContainerAppConsoleLogs_CL`, `AuditTrail_CL`). Every request is logged as
  `METHOD /path status=… duration_ms=…`. Tokens, keys and passwords are never logged.
- Rollback: switch traffic to the previous revision (`az containerapp ingress traffic set`).
