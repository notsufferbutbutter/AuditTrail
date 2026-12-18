# AuditTrail: AI Agent Implementation Requirements (v2)
---

## 0. Instructions for the AI Agent

Build AuditTrail, a small multi-tenant audit-log application that runs on Microsoft Azure and Google Cloud.

The purpose of this student cloud-computing project is to demonstrate:

1. Infrastructure as Code using Terraform.
2. Containerized application deployment.
3. Managed PostgreSQL databases.
4. Cloud-native authentication and authorization.
5. Cloud object storage.
6. Scheduled background processing.
7. Cloud monitoring and email alerts.
8. CI/CD using GitHub Actions.
9. Portability between Azure and Google Cloud.

### Implementation principles

- Simplicity over production-grade complexity.
- Implement the specified functionality completely.
- Do not introduce features, libraries, architectural layers, or abstractions unless required by these specifications.
- Use one NestJS backend and one Angular frontend.
- Use one Docker image for the web application and scheduled analysis job.
- Use the same business logic and SQL on both clouds.
- Use cloud-specific implementations only for authentication and object storage.
- Use managed cloud services instead of building equivalent infrastructure yourself.
- If something is unclear, choose the simplest reasonable solution and document it in DECISIONS.md.
- Do not silently skip requirements.
- Do not claim a deployment or test succeeded unless it actually succeeded.

### Out of scope

Do not implement:

- Microservices
- Kubernetes
- Message queues
- Event buses
- Hash chains or digital signatures
- Distributed transactions
- Generic repository frameworks
- Generic rule engines
- WebSockets
- Batch ingestion
- Rate limiting
- Custom user-management interfaces
- Multi-cloud failover
- Private networking
- Terraform modules
- Terraform remote state
- Automated test frameworks
- Migration of existing production data

---

## 1. Architecture

AuditTrail consists of:

### Frontend

- Angular single-page application.
- Displays audit events and alerts.
- Authenticates users through the cloud identity provider.

### Backend

- NestJS REST API.
- Validates API keys for event ingestion.
- Verifies identity-provider JWTs for dashboard requests.
- Enforces tenant isolation.
- Stores events and alerts in PostgreSQL.
- Archives events in cloud object storage.

### Scheduled analysis

- Runs separately from the web server.
- Uses the same Docker image.
- Executes `node dist/analyze.js`.
- Detects repeated failed logins.
- Inserts alerts into PostgreSQL.
- Emits structured logs for cloud monitoring.

### Infrastructure

- Azure: Container Apps, PostgreSQL Flexible Server, Blob Storage, Entra ID and Azure Monitor.
- Google Cloud: Cloud Run, Cloud SQL, Cloud Storage, Identity Platform and Cloud Monitoring.

### Architecture constraints

Only two interfaces may have cloud-specific implementations:

1. `EventArchive`
2. `TokenVerifier`

The frontend may contain cloud-specific authentication adapters because MSAL and Firebase require different SDKs.

Controllers, business services, SQL queries and dashboard components must remain cloud-independent.

---

## 2. Fixed Technology Stack

| Component | Technology |
|---|---|
| Backend | NestJS + TypeScript |
| Frontend | Angular |
| Database | PostgreSQL 14 or later |
| Database access | pg |
| Migrations | Plain SQL |
| JWT verification | jose |
| Validation | class-validator |
| Azure authentication | MSAL Angular |
| Google authentication | Firebase Auth SDK |
| Azure object storage | @azure/storage-blob |
| Google object storage | @google-cloud/storage |
| Container | Docker |
| Local development | Docker Compose |
| Infrastructure | Terraform |
| CI/CD | GitHub Actions |
| Scheduled execution | Azure Container Apps Jobs / Cloud Run Jobs |

Use pg rather than TypeORM to avoid introducing ORM entities and configuration.

---

## 3. Repository Structure

```
audittrail/
├── backend/
│   ├── src/
│   │   ├── main.ts
│   │   ├── app.module.ts
│   │   ├── analyze.ts
│   │   ├── ingest/
│   │   │   ├── ingest.controller.ts
│   │   │   ├── ingest.service.ts
│   │   │   └── ingest.dto.ts
│   │   ├── events/
│   │   │   ├── events.controller.ts
│   │   │   └── events.service.ts
│   │   ├── alerts/
│   │   │   ├── alerts.controller.ts
│   │   │   └── alerts.service.ts
│   │   ├── auth/
│   │   │   ├── api-key.guard.ts
│   │   │   ├── user-auth.guard.ts
│   │   │   ├── roles.decorator.ts
│   │   │   ├── token-verifier.ts
│   │   │   ├── entra-token-verifier.ts
│   │   │   ├── firebase-token-verifier.ts
│   │   │   └── stub-token-verifier.ts
│   │   ├── archive/
│   │   │   ├── event-archive.ts
│   │   │   ├── blob-event-archive.ts
│   │   │   ├── gcs-event-archive.ts
│   │   │   └── local-event-archive.ts
│   │   └── db/
│   └── package.json
├── frontend/
├── db/
│   └── migrations/
│       ├── 001_init.sql
│       └── 002_seed.sql
├── terraform/
│   ├── azure/
│   │   ├── main.tf
│   │   ├── variables.tf
│   │   └── outputs.tf
│   └── gcp/
│       ├── main.tf
│       ├── variables.tf
│       └── outputs.tf
├── scripts/
│   ├── migrate.ts
│   └── set-gcp-claims.ts
├── .github/
│   └── workflows/
│       └── deploy.yml
├── docker-compose.yml
├── Dockerfile
├── demo.http
├── README.md
└── DECISIONS.md
```

Use:

```
CLOUD=azure
CLOUD=gcp
CLOUD=local
```

to select cloud-specific implementations.

Do not create additional abstraction layers.

---

## 4. Functional Requirements

### FR-01: Event Ingestion

Endpoint:

```
POST /v1/ingest
```

Authentication:

```
x-api-key: <api-key>
```

Request:

```json
{
  "eventId": "550e8400-e29b-41d4-a716-446655440000",
  "userId": "user-123",
  "type": "LOGIN_FAILED",
  "occurredAt": "2026-12-18T10:00:00Z",
  "metadata": {
    "ip": "192.168.1.10"
  }
}
```

Requirements:

1. Validate the request using a DTO and class-validator.
2. Hash the supplied API key using SHA-256.
3. Look up the hash in `sources.api_key_hash`.
4. Return 401 for a missing or unknown API key.
5. Obtain `tenant_id` and `source_id` exclusively from the database.
6. Never accept tenant or source identity from the request body.
7. Generate `received_at` on the server.
8. Reject duplicate `(tenant_id, event_id)` values with 409.
9. Insert the event into PostgreSQL.
10. Archive the complete event as JSON.

Archive path:

```
events/{tenantId}/{sourceId}/{eventId}.json
```

#### Consistency handling

Use this sequence:

1. Begin a PostgreSQL transaction.
2. Insert the event.
3. Write the archive object using create-only semantics.
4. Commit the transaction.
5. Return 201.

If the archive write fails, roll back the transaction and return 500.

**[v2]** If the create-only write fails because the archive object **already exists**, treat this as success and continue with the commit. This happens when a previous attempt archived the event but its database commit failed; without this rule, every retry of that event would return 500 permanently.

If the database commit fails after the archive write, return 500 and log the failure.

Document in DECISIONS.md that the database and object storage do not support one atomic transaction.

Do not implement distributed transactions or a recovery queue.

#### Responses

| Condition | HTTP status |
|---|---|
| Successfully stored and archived | 201 |
| Invalid request body | 400 |
| Missing or invalid API key | 401 |
| Duplicate event | 409 |
| Database or archive failure | 500 |

### FR-02: Event Retrieval

Endpoint:

```
GET /v1/events
```

Authentication:

```
Authorization: Bearer <token>
```

Optional query parameters:

| Parameter | Description |
|---|---|
| type | Event type |
| userId | Filter by user |
| from | Start timestamp |
| to | End timestamp |
| limit | Default 50, maximum 200 |
| offset | Pagination offset |
| tenantId | ADMIN only |

Sort:

```sql
ORDER BY occurred_at DESC, id DESC
```

Authorization:

**READER**
- Can retrieve only events belonging to their own tenant.
- Cannot override tenant filtering.

**ADMIN**
- Can retrieve events across all tenants.
- Can optionally filter by tenant.

Tenant filtering must happen in backend SQL queries, not only in Angular.

No update or delete endpoints.

### FR-03: Alert Retrieval

Endpoint:

```
GET /v1/alerts
```

Authentication and tenant rules are identical to FR-02.

Sort:

```sql
ORDER BY detected_at DESC, id DESC
```

READER sees only their tenant's alerts.
ADMIN sees alerts from all tenants, with an optional `tenantId` filter.

### FR-04: Scheduled Analysis

File:

```
backend/src/analyze.ts
```

Run command:

```
node dist/analyze.js
```

The job must:

1. Connect to PostgreSQL.
2. Find repeated failed login events.
3. Insert alerts.
4. Log newly created alerts.
5. Close the database connection.
6. Exit.

Run every five minutes.

#### Detection rule

Detect groups containing at least five `LOGIN_FAILED` events.

Group by:

```
tenant_id
source_id
user_id
5-minute time bucket
```

Use PostgreSQL:

```sql
date_bin(
  '5 minutes',
  occurred_at,
  TIMESTAMPTZ '2000-01-01 00:00:00+00'
)
```

Analyze events occurring within the last 15 minutes.

Insert alerts using:

```sql
ON CONFLICT DO NOTHING
```

This prevents duplicate alerts when the job runs again.

#### Logging

For every newly inserted alert, emit exactly one structured log line:

```json
{
  "level": "WARN",
  "msg": "ALERT REPEATED_LOGIN_FAILURES",
  "tenantId": "tenant-001",
  "userId": "user-123"
}
```

Cloud monitoring must detect this message.

#### Demonstration

Use five events whose `occurredAt` timestamps fall within the same five-minute bucket.

Expected behavior:

- Four failed logins: no alert.
- Fifth failed login: one alert.
- Run the job again: still one alert.

Do not implement additional detection rules.

---

## 5. Authentication and Authorization

### FR-05: Cloud Authentication

Users authenticate using the cloud identity provider.

There are two roles:

```
READER
ADMIN
```

Roles must originate from the identity provider.
Do not store roles in PostgreSQL.

#### Azure

Use:

- Microsoft Entra ID
- MSAL Angular
- Entra application roles

Roles: `READER`, `ADMIN`

The frontend redirects users to Microsoft login.
After authentication, Angular obtains an API access token and sends it to NestJS.

The backend verifies:

- JWT signature
- Issuer
- Audience
- Expiration
- Role claim

Use jose with Entra JWKS.

#### Azure identity configuration

Terraform must create:

1. Entra application registration.
2. Service principal.
3. Application roles.
4. API scope.
5. SPA redirect URI.
6. Access token version 2 configuration.

Configure the SPA to request an access token for the AuditTrail API scope, not merely an ID token.
The backend must validate the API access token.

**[v2]** Creating an Entra application registration through Terraform requires directory permissions that student or company tenants often do not grant. Check this early. If Terraform cannot create it, create the application registration manually in the Entra portal with the same settings, pass its IDs into Terraform as variables, document the manual steps in README.md, and record the deviation in DECISIONS.md.

Test users and app-role assignments may be configured manually.
Document the steps in README.md.

#### Google Cloud

Use:

- Identity Platform
- Firebase Authentication SDK
- Email/password authentication
- Firebase custom claims

Unlike Azure, email/password authentication does not provide an automatic hosted login page.
Therefore, the GCP frontend may display a minimal email/password form.

No sign-up or user-management interface is required.

Use:

```ts
setCustomUserClaims(uid, { role: 'READER' });
```

or:

```ts
setCustomUserClaims(uid, { role: 'ADMIN' });
```

The backend verifies the Firebase ID token using jose.

Verify:

- Signature
- Issuer
- Audience
- Expiration
- Role claim

The backend must not trust a role supplied by the frontend.

#### Role changes

The demonstration must show that changing a user's role in the identity provider changes their permissions after obtaining a fresh token.

For Firebase, force a token refresh or sign out and sign in again.

### FR-06: Tenant Mapping

PostgreSQL contains the `users` table (defined in Section 7).

After validating a token:

1. Extract the user's identity-provider ID.
2. Look up their tenant in `users`.
3. Return 403 if no mapping exists.
4. Read the role from the verified token.
5. Enforce the role in the backend.

Identity fields:

| Cloud | User identifier |
|---|---|
| Azure | `oid` |
| Google Cloud | `sub` / Firebase UID |

No tenant selection is allowed for READER.

**Important:** An ADMIN's tenant mapping still establishes that the user is a registered AuditTrail user, but the ADMIN role permits access across tenants.

---

## 6. Angular Dashboard

Two main views:

1. Login
2. Dashboard

### Login

Azure:
- Sign in button
- Redirect to Microsoft login

Google Cloud:
- Minimal email/password form
- Firebase authentication

### Dashboard

Display:

- Signed-in user's email
- Role
- Events table
- Event filters
- Alerts table
- Sign-out button

Event filters:

- Type
- User ID
- Time range

ADMIN additionally sees an optional tenant filter.

Use plain CSS.
Do not introduce Angular Material or another styling framework.

### Authentication adapter

Create one small frontend authentication service that selects the Azure or Firebase implementation.

Cloud-specific SDK imports are permitted inside the frontend authentication implementation.
Dashboard components should not directly import MSAL or Firebase SDKs.

---

## 7. Database

Use PostgreSQL 14 or later.

Create four tables.

### sources

```sql
CREATE TABLE sources (
  id SERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  api_key_hash TEXT NOT NULL UNIQUE,
  UNIQUE (tenant_id, source_id)
);
```

### users

```sql
CREATE TABLE users (
  auth_user_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL
);
```

### events

```sql
CREATE TABLE events (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  event_id UUID NOT NULL,
  user_id TEXT NOT NULL,
  type TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  metadata JSONB,
  UNIQUE (tenant_id, event_id)
);

CREATE INDEX ON events (tenant_id, occurred_at DESC);
```

### alerts

```sql
CREATE TABLE alerts (
  id BIGSERIAL PRIMARY KEY,
  rule TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  bucket_start TIMESTAMPTZ NOT NULL,
  event_count INT NOT NULL,
  detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (rule, tenant_id, source_id, user_id, bucket_start)
);
```

### Seed data

Create:

- tenant-001
- tenant-002
- One source per tenant
- One known demo API key per source

Store only SHA-256 hashes in PostgreSQL.

Document demo API keys in README.md and explicitly mark them as demonstration credentials.

Create identity-provider users separately, then insert their IDs into the `users` table.

### Migrations

Use:

```
db/migrations/001_init.sql
db/migrations/002_seed.sql
```

Provide:

```
npm run migrate
```

Migrations must be applied before the application is used.

Use a simple migration script that applies SQL files in order and does not rerun completed migrations.
Do not introduce a migration framework.

---

## 8. Cloud-Specific Implementations

Only two backend interfaces require cloud-specific implementations.

### EventArchive

```ts
export interface EventArchive {
  save(event: AuditEvent): Promise<void>;
}
```

| Environment | Implementation |
|---|---|
| Azure | BlobEventArchive |
| Google Cloud | GcsEventArchive |
| Local | LocalEventArchive |

**Azure** — Use `@azure/storage-blob` and `@azure/identity`. Authenticate using the managed identity. Use create-only object writes.

**Google Cloud** — Use `@google-cloud/storage`. Authenticate using the Cloud Run service account. Use create-only object writes.

**Local** — Write JSON files to:

```
./archive/events/{tenantId}/{sourceId}/{eventId}.json
```

**[v2]** In all three implementations, an "object already exists" result from the create-only write must be reported to the caller as success (see FR-01).

### TokenVerifier

```ts
export interface TokenVerifier {
  verify(token: string): Promise<VerifiedUser>;
}
```

| Environment | Implementation |
|---|---|
| Azure | EntraTokenVerifier |
| Google Cloud | FirebaseTokenVerifier |
| Local | StubTokenVerifier |

The verified user must contain the authenticated user ID and role.

### Local authentication

Allow `dev-reader` and `dev-admin` only when `CLOUD=local`.

The stub verifier must never be active in Azure or GCP.

---

## 9. Configuration

Use environment variables.

| Variable | Purpose |
|---|---|
| CLOUD | azure / gcp / local |
| DATABASE_URL | PostgreSQL connection string |
| ARCHIVE_BUCKET | Blob container or GCS bucket |
| AZURE_STORAGE_ACCOUNT | Azure storage account |
| AUTH_ISSUER | Expected JWT issuer |
| AUTH_AUDIENCE | Expected JWT audience |
| AUTH_JWKS_URL | JWKS endpoint |
| PORT | Default 8080 |
| AZURE_CLIENT_ID | Azure application client ID |
| AZURE_AUTHORITY | Azure authentication authority |
| AZURE_API_SCOPE | Azure API scope |
| FIREBASE_API_KEY | Firebase web API key |
| FIREBASE_PROJECT_ID | Firebase project ID |
| FIREBASE_AUTH_DOMAIN | Firebase authentication domain |

The backend serves public frontend configuration through:

```
GET /config.json
```

Do not expose:

- Database credentials
- Service account credentials
- API keys used for ingestion
- Access tokens
- Passwords

The Firebase web API key is client configuration, not a server-side secret.

---

## 10. Azure Infrastructure

Directory: `terraform/azure/`

Use Terraform with flat configuration files. No modules or remote state.

Resource names should begin with `audittrail-`.

### Required resources

| Resource | Configuration |
|---|---|
| Resource group | Tag project=audittrail |
| Log Analytics | Workspace for Container Apps |
| Azure Container Registry | Basic SKU |
| PostgreSQL Flexible Server | Small burstable instance |
| Storage account | Public blob access disabled |
| Blob container | events |
| Managed identity | Application and job identity |
| Container Apps environment | Hosts application and job |
| Container App | HTTPS ingress |
| Container Apps Job | Every five minutes |
| Entra application | Authentication and app roles |
| Entra service principal | Role assignment |
| Azure Monitor | Log alert |
| Action group | Email notification |

### PostgreSQL

Use PostgreSQL 14 or later.
Use public connectivity with the required firewall configuration.
Configure SSL correctly.
Do not add private networking.

### Container App

```
min replicas: 0
max replicas: 1
port: 8080
HTTPS ingress: enabled
```

The application must use the managed identity to access Blob Storage.

### Container Apps Job

Schedule: `*/5 * * * *`

Command: `node dist/analyze.js`

The job requires:

- The application image
- Database connection
- Required secrets
- Managed identity
- Appropriate network access

### Monitoring

Create an Azure Monitor log-search alert matching:

```
ALERT REPEATED_LOGIN_FAILURES
```

Use the actual Container Apps console log table and fields available in the deployed workspace.

Configure an action group with an email receiver.

Document that monitoring ingestion and email delivery may take several minutes.

### Archive retention

Configure an unlocked, time-based retention policy of one day.

Demonstrate that deletion or modification is rejected during retention.

Document that Terraform cleanup may need to wait until retention expires.

---

## 11. Google Cloud Infrastructure

Directory: `terraform/gcp/`

Use flat Terraform files. No modules or remote state.

### Required resources

| Resource | Configuration |
|---|---|
| Required APIs | Enable cloud services |
| Artifact Registry | Docker repository |
| Cloud SQL | PostgreSQL |
| Cloud Storage | Archive bucket |
| Secret Manager | Database connection |
| Service account | Application identity |
| Cloud Run | Web application |
| Cloud Run Job | Analysis |
| Cloud Scheduler | Every five minutes |
| Identity Platform | Email/password authentication |
| Cloud Logging | Structured logs |
| Cloud Monitoring | Alerting policy |
| Notification channel | Email |

### Required APIs

Enable the APIs needed for:

- Cloud Run
- Cloud SQL Admin
- Artifact Registry
- Secret Manager
- Cloud Scheduler
- Identity Toolkit
- Cloud Logging
- Cloud Monitoring
- Cloud Storage

### Cloud SQL

Use the smallest suitable PostgreSQL instance.
Connect Cloud Run and Cloud Run Jobs through the Cloud SQL integration.
Ensure both the application and job receive the required database configuration.

### Cloud Run

```
minimum instances: 0
maximum instances: 1
container port: 8080
```

The service must be publicly accessible.
API authentication remains enforced by NestJS.

### Cloud Run Job

Command: `node dist/analyze.js`

The job must:

- Access Cloud SQL
- Receive the required secrets
- Use the application service account
- Exit after analysis completes

### Cloud Scheduler

Schedule: `*/5 * * * *`

Configure authenticated invocation of the Cloud Run Job.
The Scheduler identity needs permission to execute the job.

### Identity Platform

Enable email/password authentication.
Create demonstration users manually.

Set roles using `scripts/set-gcp-claims.ts`.

The script must accept:

- Firebase UID
- READER or ADMIN role

Document how to refresh tokens after changing roles.

### Monitoring

Create a log-based metric for:

```
jsonPayload.msg="ALERT REPEATED_LOGIN_FAILURES"
```

Create an alerting policy using that metric.
Configure an email notification channel.
Allow for monitoring and notification delays during testing.

### Archive retention

Configure an unlocked, one-day GCS retention policy.

Demonstrate that archived objects cannot be deleted or overwritten during the retention period.

---

## 12. Containerization

Create one multi-stage Dockerfile.

Build stages:

1. Install dependencies.
2. Build Angular.
3. Build NestJS.
4. Create the runtime image.

The runtime image must contain:

- Compiled NestJS application
- Compiled Angular static files
- Compiled analysis entry point
- Required production dependencies

NestJS serves Angular's static files.

The same image must support:

- Web application: `node dist/main.js`
- Analysis job: `node dist/analyze.js`

Do not create a second Dockerfile.

---

## 13. Local Development

Use Docker Compose with:

1. PostgreSQL
2. AuditTrail application

Run with `CLOUD=local`.

Local development must support:

- Event ingestion
- Event retrieval
- Alert retrieval
- Analysis
- Stub authentication
- Local archive storage
- Health endpoint

### Health endpoint

```
GET /health
```

Return:

```json
{ "status": "ok" }
```

with HTTP 200 if PostgreSQL is reachable.
Return HTTP 503 if PostgreSQL is unavailable.

---

## 14. Initial Deployment and Database Setup

The initial deployment must handle the fact that cloud services cannot reference a nonexistent container image.

### Required behavior

Use a simple bootstrap deployment process.

Preferred approach:

1. Create the container registry and prerequisite infrastructure.
2. Build the application image.
3. Push the image to the registry.
4. Create the cloud application and scheduled job using that image.
5. **[v2]** Register the application URL with the identity provider. The Container App / Cloud Run URL only exists after step 4. Pass it into Terraform as a variable (or read it from a Terraform output) and apply again so that:
   - Azure: the URL is added as the Entra SPA redirect URI.
   - GCP: the URL's domain is added to the Identity Platform authorized domains.
   Login will fail until this step is completed.
6. Apply database migrations.
7. Configure demonstration users.
8. Verify the deployment.

Terraform may be applied in stages for initial bootstrap.

Document the exact commands in README.md.

Do not introduce a separate deployment orchestration framework.

### Migration requirements

Provide one migration command:

```
npm run migrate
```

Document how it connects to each cloud database.

Do not run migrations automatically on every application request or scheduled-job execution.

---

## 15. CI/CD

File: `.github/workflows/deploy.yml`

### Triggers

- Push to main: deploy Azure.
- Manual `workflow_dispatch`: choose Azure or GCP.

Input:

```yaml
cloud:
  type: choice
  options:
    - azure
    - gcp
```

### Workflow

1. Checkout repository.
2. Authenticate to the selected cloud.
3. Build Docker image.
4. Push image to the selected container registry.
5. Update the web application.
6. Update the scheduled job.

Azure:

```
az containerapp update
az containerapp job update
```

Google Cloud:

```
gcloud run deploy
gcloud run jobs update
```

### Authentication

Prefer:

- Azure federated credentials
- Google Workload Identity Federation

If unavailable, use GitHub Secrets for deployment credentials and document the decision.

Never commit deployment credentials.

### Restrictions

- Do not run Terraform automatically in GitHub Actions.
- Do not add approval environments.
- Do not add complex deployment strategies.
- Do not implement blue-green deployments.

---

## 16. Acceptance Tests

Create `demo.http`.

The same HTTP requests must work against Azure and Google Cloud.

Use environment-specific variables for:

```
baseUrl
apiKeyTenant001
apiKeyTenant002
readerToken
adminToken
```

Tokens may be obtained manually.
No automated authentication framework is required.

**[v2] Dynamic values.** Requests that ingest events must not use hard-coded values:

- `eventId`: generate a new UUID per request (e.g. `{{$guid}}` in VS Code REST Client). Fixed IDs return 409 on every run after the first.
- `occurredAt`: use the current time (e.g. `{{$datetime iso8601}}`). The analysis job only looks at the last 15 minutes, so fixed timestamps are too old and no alert would be created.
- Only test 5 (duplicate event) deliberately reuses the `eventId` from test 2.

### Required tests

| # | Test | Expected |
|---|---|---|
| 1 | GET /health | 200 |
| 2 | Ingest valid event | 201 |
| 3 | Ingest without API key | 401 |
| 4 | Ingest invalid body | 400 |
| 5 | Ingest duplicate event | 409 |
| 6 | GET /v1/events without token | 401 |
| 7 | READER retrieves events | Own tenant only |
| 8 | ADMIN retrieves events | Both tenants |
| 9 | Four failed logins, execute job | No alert |
| 10 | Fifth failed login, execute job | One alert |
| 11 | Execute job again | Still one alert |
| 12 | Delete retained archive object | Rejected |
| 13 | Change role in identity provider | Permissions change after token refresh |
| 14 | Verify cloud monitoring | Email notification received |
| 15 | GET /health with DB unavailable | 503 |

For tests 9–11, all five failed-login events must have timestamps within the same five-minute bucket. Send them promptly one after another; if they cross a five-minute boundary, repeat the test with a new `userId`.

### Manual job execution

Document the commands for both clouds.

Azure: `az containerapp job start`

Google Cloud: `gcloud run jobs execute`

Include the necessary resource names, resource group, region and project parameters in README.md.

---

## 17. Documentation

Create README.md and DECISIONS.md.

### README.md

Include:

1. Project overview.
2. Architecture.
3. Local setup.
4. Azure setup.
5. GCP setup.
6. Terraform deployment commands.
7. Container image bootstrap steps (including the redirect URI / authorized domain step).
8. Database migration commands.
9. Test-user creation.
10. Role assignment.
11. API-key setup.
12. Running demo.http.
13. Manually triggering analysis jobs.
14. Monitoring and email verification.
15. Archive retention verification.
16. CI/CD setup.
17. Azure-to-GCP service mapping.
18. Cloud-specific files.
19. Known limitations.
20. Cleanup instructions and cost considerations.

### DECISIONS.md

Record only meaningful implementation decisions. Examples:

- Why pg was selected instead of TypeORM.
- Why database migrations are executed explicitly.
- Why GCP uses an email/password form.
- Why the application uses one container image.
- Why PostgreSQL and object storage cannot be updated atomically, and why an existing archive object is treated as success.
- Which CI/CD authentication method was selected.
- Whether the Entra application registration was created by Terraform or manually.
- Any necessary deviations from the requirements.

Keep entries short.

---

## 18. Implementation Order

Follow this order.

### Stage 1: Local application

1. Create repository structure.
2. Implement PostgreSQL schema and migrations.
3. Implement NestJS endpoints.
4. Implement API-key authentication.
5. Implement local JWT stub.
6. Implement local archive.
7. Implement analysis job.
8. Implement Angular dashboard.
9. Configure Docker Compose.
10. Verify local functionality.

### Stage 2: Azure **[v2: reordered — code before deployment]**

1. Implement Azure Blob archive.
2. Implement Entra JWT verification.
3. Implement MSAL login in the frontend.
4. Check early whether Terraform can create the Entra application registration (see Section 5).
5. Implement Terraform infrastructure.
6. Bootstrap container registry and image.
7. Deploy PostgreSQL, Container App and job.
8. Register the Container App URL as the Entra redirect URI and apply Terraform again.
9. Apply migrations.
10. Create test users and assign roles.
11. Configure Azure Monitor alert.
12. Configure GitHub Actions.
13. Execute acceptance tests.

### Stage 3: Google Cloud **[v2: reordered — code before deployment]**

1. Implement GCS archive.
2. Implement Firebase JWT verification.
3. Implement Firebase login in the frontend.
4. Implement Terraform infrastructure.
5. Bootstrap Artifact Registry and image.
6. Deploy Cloud SQL, Cloud Run and job.
7. Add the Cloud Run domain to the Identity Platform authorized domains and apply Terraform again.
8. Apply migrations.
9. Create users and assign custom claims.
10. Configure Cloud Scheduler.
11. Configure Cloud Monitoring.
12. Configure GitHub Actions.
13. Execute the same acceptance tests.

### Stage 4: Verification

1. Verify both cloud deployments.
2. Verify tenant isolation.
3. Verify role changes.
4. Verify archived objects.
5. Verify scheduled jobs.
6. Verify monitoring email notifications.
7. Verify CI/CD deployments.
8. Complete README.md and DECISIONS.md.

---

## 19. Completion Criteria

The project is complete only when:

- [ ] Local development works with Docker Compose.
- [ ] Azure infrastructure is deployed through Terraform.
- [ ] GCP infrastructure is deployed through Terraform.
- [ ] The application runs on Azure Container Apps.
- [ ] The application runs on Google Cloud Run.
- [ ] PostgreSQL is used on both clouds.
- [ ] Event ingestion validates API keys.
- [ ] Events are archived in Azure Blob Storage and GCS.
- [ ] Azure users authenticate through Entra ID.
- [ ] GCP users authenticate through Identity Platform.
- [ ] Roles come from the respective identity provider.
- [ ] READER tenant isolation works.
- [ ] ADMIN cross-tenant access works.
- [ ] Scheduled analysis creates alerts.
- [ ] Repeated job execution does not create duplicate alerts.
- [ ] Cloud monitoring detects alerts.
- [ ] Email notifications are delivered.
- [ ] Archive retention prevents deletion during the retention period.
- [ ] GitHub Actions deploys the application.
- [ ] The same demo.http requests work against both clouds.
- [ ] README.md documents deployment and verification.
- [ ] DECISIONS.md documents deviations and tradeoffs.

---

## 20. Final Instructions to the Coding Agent

Implement the project, not just a plan.

Work incrementally and verify each stage before proceeding.

Follow these rules:

1. Do not add features outside the requirements.
2. Do not introduce additional architectural layers.
3. Keep cloud-specific code isolated.
4. Prefer straightforward code over elaborate abstractions.
5. Never expose credentials in source code or logs.
6. Do not fabricate successful tests or deployment results.
7. If cloud permissions or credentials are missing, clearly report the blocker and continue with work that does not require them.
8. Document any unavoidable deviation in DECISIONS.md.
9. Keep the application understandable to a student who is learning cloud computing.
10. Deliver working code, Terraform, Docker configuration, GitHub Actions, documentation and the HTTP demonstration file.

The final result should be a small, understandable application that demonstrates how the same business functionality can be implemented using native services from two different cloud providers.
