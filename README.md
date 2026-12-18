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
- Monitoring, alert rules, action group and budget: `terraform/azure/` (the older
  `infra/log-analytics.bicep` stays until the Terraform setup is applied and checked).
- Logs: Log Analytics (`ContainerAppConsoleLogs_CL`, `AuditTrail_CL`). Every request is logged as
  `METHOD /path status=… duration_ms=…`. Tokens, keys and passwords are never logged.
- Rollback: switch traffic to the previous revision (`az containerapp ingress traffic set`).

## Infrastructure with Terraform (Azure)

`terraform/azure/` describes the whole Azure setup: resource group `audittrail-rg`, Log Analytics,
container registry, managed identity, PostgreSQL Flexible Server (Entra login only), Container
Apps environment and app (0–1 replicas, HTTPS), log ingestion (endpoint, rule, table), the three
alert rules, the e-mail and webhook action group, and a monthly budget. Flat files, local state,
no modules. The state file contains secrets and is git-ignored.

Status: `terraform validate` passes. It has **not** been applied or planned against a real
subscription. The running environment was created by hand, so do not apply it there (names would
collide); use a fresh subscription or resource group, or `terraform import` first.
Decisions and deviations: [DECISIONS.md](DECISIONS.md).

Bootstrap on a fresh subscription (the app cannot start before an image exists in the registry):

```bash
az login && az account set --subscription <subscription id>
cd terraform/azure
cp terraform.tfvars.example terraform.tfvars          # fill in your values
export TF_VAR_monitor_webhook_token=$(openssl rand -hex 32)   # keep it; the state stores it too
terraform init
terraform apply -target=azurerm_resource_group.main -target=azurerm_container_registry.main
cd ../.. && az acr build -r <acr_name> -t audittrail:bootstrap .   # builds in Azure, no local Docker
cd terraform/azure && terraform plan && terraform apply
```

Then, once (the app answers 503 on `/health/ready` until the database is set up):

1. **Migrate and create the app's database login** as the Entra admin, see
   [docs/DATABASE.md](docs/DATABASE.md). Use the outputs `postgres_host`, `app_identity_name` and
   `app_identity_principal_id`: `pgaadauth_create_principal_with_oid('<name>', '<principal id>', false, false)`,
   then `GRANT audittrail_app TO "<name>"`.
2. **Entra redirect URI:** in the Entra portal add `<app_url>/redirect.html` (output `app_url`) as a
   single-page-application redirect URI of the frontend app registration. Login fails until this is done.
3. **Register an application and API key:** `python -m backend.admin register --app "Demo Shop" --source auth-service --env dev`
   with the admin database login (the key is shown once).
4. **CI/CD:** set `ACR`, `APP` and `RG` in the workflow to the new names if they differ.
   Terraform ignores the image, so pipeline deployments are not reverted.

Verify: `GET <app_url>/health/ready` returns 200, then run [demo.http](demo.http). Monitoring
ingestion and the alert e-mail can take several minutes. Clean up with `terraform destroy`; the
database, registry and Log Analytics are the main costs while they exist.

## Demo requests

[demo.http](demo.http) (VS Code REST Client) works against any deployment: health, valid ingest
(201), missing key (401), invalid body (422), retry (200), conflicting duplicate (409), dashboard
API without login (401) and a five-failure brute force that creates an alert. It has not been run
against a live deployment yet.
