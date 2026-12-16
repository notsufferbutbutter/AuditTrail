# AuditTrail auf Google Cloud

Dieselbe Anwendung, dasselbe Docker-Image wie in Azure. Was sich unterscheidet, steuern nur
Umgebungsvariablen:

| Variable | Azure | Google Cloud |
| --- | --- | --- |
| `DB_AUTH` | `managed-identity` | `gcp-iam` |
| `PGHOST` | `audittrail-db-idc.postgres.database.azure.com` | `/cloudsql/<projekt>:europe-west3:audittrail-db` |
| `PGUSER` | `audittrail-api-mi` | `audittrail-api@<projekt>.iam` |
| `LOG_SINK` | `azure` (oder leer + `LOG_ANALYTICS_*`) | `stdout` |
| `MONITOR_WEBHOOK_TOKEN` | Container-App-Secret | Secret Manager |
| Webhook-Pfad | `/v1/integrations/azure-monitor` | `/v1/integrations/gcp-monitoring` |

Alle Befehle unten laufen in der **Cloud Shell** (Bash, oben rechts in der Console).
`PROJECT` einmal setzen:

```bash
PROJECT=$(gcloud config get-value project)
REGION=europe-west3
SA=audittrail-api@$PROJECT.iam.gserviceaccount.com
```

## 1. Dienste aktivieren

```bash
gcloud services enable run.googleapis.com sqladmin.googleapis.com artifactregistry.googleapis.com \
  cloudbuild.googleapis.com secretmanager.googleapis.com logging.googleapis.com monitoring.googleapis.com
```

## 2. Service Account der App (Least Privilege)

Nicht den Compute-Standard-Account verwenden: der hat oft die Rolle Editor auf dem ganzen Projekt.

```bash
gcloud iam service-accounts create audittrail-api --display-name="AuditTrail API (Cloud Run)"
gcloud projects add-iam-policy-binding $PROJECT --member=serviceAccount:$SA --role=roles/cloudsql.client
gcloud projects add-iam-policy-binding $PROJECT --member=serviceAccount:$SA --role=roles/cloudsql.instanceUser
```

## 3. Cloud SQL for PostgreSQL

Kleinste Stufe, IAM-Anmeldung an, **keine autorisierten Netzwerke** (Zugriff nur über den
Cloud-SQL-Anschluss von Cloud Run und den Auth Proxy).

```bash
gcloud sql instances create audittrail-db --database-version=POSTGRES_16 --edition=ENTERPRISE \
  --tier=db-f1-micro --region=$REGION --database-flags=cloudsql.iam_authentication=on \
  --backup-start-time=02:00
gcloud sql databases create audittrail --instance=audittrail-db
# Datenbank-Nutzer für den Service Account (Name = E-Mail ohne .gserviceaccount.com)
gcloud sql users create audittrail-api@$PROJECT.iam --instance=audittrail-db --type=cloud_iam_service_account
```

## 4. Migrationen ausführen (einmalig, als postgres)

```bash
# starkes Einmal-Passwort, nirgends speichern
PGADMINPW=$(openssl rand -base64 24)
gcloud sql users set-password postgres --instance=audittrail-db --password="$PGADMINPW"
cloud-sql-proxy $PROJECT:$REGION:audittrail-db --port 5432 &
# im Repo-Ordner (hochladen oder git clone):
pip install -r requirements.txt
DATABASE_URL="postgresql://postgres:$PGADMINPW@127.0.0.1:5432/audittrail" python -m backend.migrate
psql "postgresql://postgres:$PGADMINPW@127.0.0.1:5432/audittrail" \
  -c "GRANT audittrail_app TO \"audittrail-api@$PROJECT.iam\";"
```

Danach muss die App sich nur noch als Service Account anmelden; das postgres-Passwort
wird nicht mehr gebraucht.

## 5. Image bauen

```bash
gcloud artifacts repositories create audittrail --repository-format=docker --location=$REGION
gcloud builds submit --tag $REGION-docker.pkg.dev/$PROJECT/audittrail/audittrail:v1 .
```

## 6. Webhook-Token in Secret Manager

```bash
openssl rand -hex 32 | tr -d '\n' | gcloud secrets create monitor-webhook-token --data-file=-
gcloud secrets add-iam-policy-binding monitor-webhook-token --member=serviceAccount:$SA \
  --role=roles/secretmanager.secretAccessor
```

## 7. Deploy auf Cloud Run

```bash
gcloud run deploy audittrail-api --image=$REGION-docker.pkg.dev/$PROJECT/audittrail/audittrail:v1 \
  --region=$REGION --service-account=$SA --allow-unauthenticated \
  --add-cloudsql-instances=$PROJECT:$REGION:audittrail-db \
  --set-env-vars=DB_AUTH=gcp-iam,PGHOST=/cloudsql/$PROJECT:$REGION:audittrail-db,PGDATABASE=audittrail,PGUSER=audittrail-api@$PROJECT.iam,LOG_SINK=stdout,APP_ORIGIN=https://placeholder.example \
  --set-secrets=MONITOR_WEBHOOK_TOKEN=monitor-webhook-token:latest
URL=$(gcloud run services describe audittrail-api --region=$REGION --format='value(status.url)')
gcloud run services update audittrail-api --region=$REGION --update-env-vars=APP_ORIGIN=$URL
curl -s $URL/health/ready
```

`--allow-unauthenticated` heißt nur: Cloud Run lässt Anfragen durch. Die App prüft selbst
API-Key (Einlieferung) und Entra-Login (Dashboard).

**Danach in Azure (Entra ID → App-Registrierungen → Frontend-App → Authentifizierung):**
`$URL` als Redirect-URI (Single-Page-Anwendung) eintragen. Der Login bleibt Entra ID.

## 8. Cloud-Analyse: log-basierte Metrik, Alert-Policy, Webhook

Jedes Event steht in Cloud Logging als `jsonPayload.audittrail_event` (11 Felder, ohne IP).

```bash
cat > failed-logins.yaml <<'EOF'
description: Fehlgeschlagene Logins je Nutzer (AuditTrail)
filter: >-
  resource.type="cloud_run_revision" AND jsonPayload.message="audittrail_event"
  AND jsonPayload.audittrail_event.Action="user.login" AND jsonPayload.audittrail_event.Outcome="failure"
labelExtractors:
  ActorId: EXTRACT(jsonPayload.audittrail_event.ActorId)
  Environment: EXTRACT(jsonPayload.audittrail_event.Environment)
  ApplicationId: EXTRACT(jsonPayload.audittrail_event.ApplicationId)
metricDescriptor:
  metricKind: DELTA
  valueType: INT64
  labels:
  - key: ActorId
  - key: Environment
  - key: ApplicationId
EOF
gcloud logging metrics create audittrail_failed_logins --config-from-file=failed-logins.yaml
```

In der Console:
1. **Monitoring → Alerting → Edit notification channels:** E-Mail ans Team und einen
   **Webhook** mit `$URL/v1/integrations/gcp-monitoring?token=<Token aus Secret Manager>`.
2. **Create policy:** Metrik `logging/user/audittrail_failed_logins`, gruppiert nach `ActorId`,
   Fenster 5 min, Summe, Schwelle ≥ 5 → beide Kanäle.
3. Zweite Policy für Serverfehler: log-basierte Metrik auf `textPayload=~"status=5[0-9][0-9]"`.

Die Regel „Erfolg nach Fehlversuchen“ (Takeover) bleibt in der App; Cloud Monitoring kann
mit log-basierten Metriken nur Schwellen zählen, nicht „A und danach B“.

## 9. Kosten und Account-Schutz

- Abrechnung → Budgets: Budget mit Mail bei 50 / 90 / 100 %.
- Zwei-Faktor-Anmeldung für alle Konten mit Zugriff.
- Keine Service-Account-Schlüssel (JSON-Dateien) erstellen.
- Admin-Aktivitäten stehen automatisch in den Cloud Audit Logs (Logging → Log-Explorer,
  `logName:"cloudaudit.googleapis.com%2Factivity"`).
