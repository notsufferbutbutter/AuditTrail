# Decisions and deviations

Short record of what was decided and why. The reference is `AuditTrail_Requirements_v2.md`.
Where the implementation differs from it, the difference is listed here on purpose.

## Stack

- **FastAPI, psycopg and PyJWT instead of NestJS, pg and jose.** The application was built and
  deployed on this stack before the v2 requirements existed. Rewriting a working, tested system
  the day before the presentation carries more risk than value. The architecture is the same:
  one backend, one Angular frontend, one Docker image, plain SQL migrations, no ORM.
- **Plain SQL migrations, run explicitly** with `python -m backend.migrate` by the database owner.
  The running app has no right to change the schema and never migrates itself. Files are
  numbered 001, 002, 004, 005 (there is no 003; the migrator sorts by file name, so the gap is harmless).

## Data model and API

- **Own schema** (`applications`, `services`, `api_keys`, `audit_events`, `alerts`, `cloud_alerts`)
  instead of `sources`, `users`, `events`, `alerts`. It models applications with several
  services and environments, and stores API keys as `key_id` plus SHA-256 hash with revoke and expiry.
- **Ingest contract differs** from the spec (`source_id`, `action`, `outcome`, `actor`, ...).
  The application and environment always come from the API key, never from the request body.
- **Duplicate events:** an identical retry returns 200 and stores nothing; the same `event_id`
  with different content returns 409. Retries after a network error are therefore safe.
- **Invalid body returns 422** (FastAPI/pydantic default), not 400.
- **Config endpoint** is `GET /api/auth/config`, not `/config.json`.
- **Health:** `/health` is liveness only; `/health/ready` checks the database and the log sink and
  returns 503 when one fails.

## Authentication and tenancy

- **Roles come from the identity provider:** Entra app role `Admin`, or the Google custom claim
  `roles: ["Admin"]`. Roles are not stored in PostgreSQL.
- **One role (Admin) and no tenant isolation.** Every admin sees all applications. This is a known
  limitation (also listed in ARCHITECTURE.md). The `READER` role and a `users` table would be the next step.
- **Sign-in token is exchanged once for a server-side session cookie** (HttpOnly, SameSite=Lax),
  and the stored token is re-validated on every request. No token is kept in the browser.
  Sessions are in memory, so the app runs as a single instance and a restart signs users out.
- **Provider is configuration** (`AUTH_PROVIDER=entra|google`), not a `TokenVerifier` abstraction,
  and there is no stub login. Local work needs a real Entra or Google login.
- **Entra app registration was created manually** in the Entra portal, not by Terraform. Student and
  company tenants usually do not allow application registration through Terraform. Terraform only
  receives its IDs as variables. The SPA redirect URI `<app url>/redirect.html` is added by hand.
- **GCP login uses Google sign-in** (Identity Platform popup), not an email/password form.

## Analysis and monitoring

- **Analysis runs inline when an event is ingested** (brute-force and account-takeover rules in
  `backend/audit/analysis.py`), not as a separate scheduled job. A scheduled job would be a third
  copy of the same detection. Scheduled analysis in the cloud is done by Azure Monitor alert rules
  (every minute) and, on GCP, by a log-based metric with an alert policy.
- **Cloud-side copy of events:** every event is also sent to Log Analytics (Azure) or stdout, which
  Cloud Logging collects (GCP), as 11 fields without IP, targets or metadata. Cloud alert rules
  analyse that copy independently and send e-mail. Their results are posted back to the app by
  webhook and stored in `cloud_alerts`, so the dashboard shows both alert lists.
- **No `ALERT REPEATED_LOGIN_FAILURES` log line.** Cloud rules match the event copy instead.
- **Storing and forwarding are not atomic.** An event is stored first. If forwarding to the log
  service fails, the request returns 503; the retry is safe because the duplicate is ignored.

## Archive

- **No object storage archive.** Immutability comes from a database trigger plus a least-privilege
  role. This does not stop a database administrator, and backups are the managed database's own.
  Archiving each event to Blob Storage or GCS with a retention policy is the documented next step.

## Infrastructure and CI/CD

- **Terraform for Azure lives in `terraform/azure/`** (flat files, no modules, local state, state is
  git-ignored because it holds secrets). It replaces `infra/log-analytics.bicep`, which stays in the
  repository until the Terraform configuration has been applied and checked. Google Cloud is still
  set up with the `gcloud` commands in `docs/GOOGLE_CLOUD.md`.
- **Terraform has been validated (`terraform validate`) but not applied or planned against a real
  subscription.** The running Azure environment was created by hand, so applying the configuration
  there would create a second set of resources or require `terraform import`.
- **Container port is 8000** (the image's default), not 8080.
- **PostgreSQL uses public access with the "allow Azure services" firewall rule**, because Container
  Apps (Consumption) have no fixed outbound IP. Login still requires a valid Entra token
  (password login is disabled). Target state: VNet and private endpoint.
- **CI/CD:** `.github/workflows/container-deploy.yml` tests, builds and deploys to both clouds on
  every push to `main`. GitHub signs in with OIDC (Azure) and Workload Identity Federation (Google),
  so no deployment credentials are stored. Terraform is not run by GitHub Actions. The workflow has
  no cloud selector and no job update step because there is no separate job.
- **No demo credentials are committed.** API keys are created with `python -m backend.admin register`
  and shown once.
