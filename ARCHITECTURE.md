# Architecture

## What is implemented (up to Aufgabe 4)

| Building block | Implementation |
| --- | --- |
| AuditTrail Dashboard | Angular app in `frontend/`: events, alerts, detail view, resolve, Azure Monitor alerts, admin tools (upload, API keys) |
| IdentityService | Microsoft Entra ID (MSAL popup login in `frontend/src/app/auth.service.ts`), app role `Admin` |
| AuthenticationGuard / AuthorizationService | `current_user` and `require_admin` in `backend/auth/dependencies.py`, token check in `backend/auth/entra.py` |
| ApiKeyGuard | `require_source_key` in `backend/audit/dependencies.py`, hashed keys in `backend/repositories.py` |
| IngestController / AuditService | `backend/audit/routes.py`, `backend/audit/pipeline.py` |
| AlertService / Analysis | Rules in `backend/audit/analysis.py` (repeated failures, account takeover) |
| AuditStorageService | Azure Database for PostgreSQL, `backend/audit/postgres.py`, append-only trigger + least-privilege role |
| Cloud analysis | Azure Log Analytics + Azure Monitor KQL rules; results come back via webhook (`backend/audit/azure_monitor.py`) |
| Cloud Logging / Monitoring | Container App logs in Log Analytics, `/health/ready`, alert rules, action group, budget (`infra/`) |

**Deviation from the diagram:** the diagram shows NestJS and Google Cloud services. The running
application uses FastAPI (Python), Microsoft Entra ID and Azure Container Apps. The roles of the
blocks stay the same; the port to Google Cloud follows in Aufgabe 5.

## Overview

```mermaid
flowchart LR
    Customer["Customer application"] -->|"POST /v1/ingest (API key)"| Backend
    Admin["Admin (browser)"] --> Frontend["Angular dashboard"]
    Frontend -->|"popup login"| Entra["Microsoft Entra ID"]
    Frontend -->|"/api/auth, /v1 (session cookie)"| Backend
    Backend["FastAPI (Azure Container Apps)"] -->|"managed identity"| DB[("PostgreSQL")]
    Backend -->|"Logs Ingestion API"| LA["Log Analytics"]
    LA --> Monitor["Azure Monitor alert rules"]
    Monitor -->|"webhook"| Backend
    Monitor -->|"e-mail"| Team["Operations team"]
    GitHub["GitHub Actions"] -->|"test, build, deploy"| Backend
```

FastAPI serves the built Angular files and the API from the same address, so the
browser needs no CORS configuration. In development, Angular's proxy forwards
`/api` to Python.

## Login and logout

1. The browser logs in at Microsoft (MSAL, authorization code flow with PKCE) and
   receives an access token for our API (scope `access_as_user`).
2. `POST /api/auth/login` checks the token: Microsoft's signature, issuer, audience,
   tenant, expiry, our frontend client and the scope. If valid, the server creates a
   random session ID and stores it in memory (`backend/auth/sessions.py`).
3. The ID is sent as cookie `audittrail_session` (HttpOnly, SameSite=Lax, Secure on HTTPS).
   The Microsoft token is dropped by the browser; nothing is kept in local storage.
4. Every protected endpoint uses the `current_user` dependency: no valid session → **401**;
   audit data additionally needs the app role `Admin` (`require_admin`) → otherwise **403**.
5. `POST /api/auth/logout` deletes the session on the server. The old cookie is useless afterwards.

## Security decisions

| Risk | Measure |
| --- | --- |
| Someone calls the API without logging in | Server-side check on every protected endpoint (hiding buttons is not enough) |
| Stolen or reused session after logout | Random 256-bit session IDs, server-side expiry (1 h), deleted on logout |
| Forged tokens | Signature check against Microsoft's public keys; wrong tenant/audience/client/scope is rejected |
| Another website triggers login/logout (CSRF) | POST requests must come from our own origin (`Origin` header) and the cookie is SameSite=Lax |
| Script reads the session | HttpOnly cookie, no token in browser storage |
| Secrets in Git | None needed: Entra IDs are public, no client secret; `.env` is git-ignored; deployment uses GitHub → Azure OIDC |

Open points: separate customers from each other (tenant isolation for admins), a shared
session store before running more than one instance, and a hash chain for tamper evidence.

## Quality and operations

- `python -m pytest -v`: integration tests of the HTTP API plus token-validation tests.
- `npm test` in `frontend/`: component tests (login, logout, document call).
- The GitHub workflow runs both and builds Angular before every deployment.
- `/health` tells whether the app runs; request logs and errors are in the Azure log stream.
- Setup, deployment and monitoring steps for the team: [README.md](README.md).
