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
| `AUTH_PROVIDER` | `entra` (Standard) | `google` + `GOOGLE_PROJECT_ID`, `GOOGLE_API_KEY` |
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

## 4. Artifact Registry (Speicher für das Image)

```bash
gcloud artifacts repositories create audittrail --repository-format=docker --location=$REGION
```

## 5. Webhook-Token in Secret Manager

```bash
openssl rand -hex 32 | tr -d '\n' | gcloud secrets create monitor-webhook-token --data-file=-
gcloud secrets add-iam-policy-binding monitor-webhook-token --member=serviceAccount:$SA \
  --role=roles/secretmanager.secretAccessor
```

## 6. Cloud-Run-Dienst einmalig anlegen (mit Platzhalter-Image)

Konfiguration (Service Account, Datenbank, Variablen, Secret) wird einmal festgelegt.
Danach tauscht die Pipeline bei jedem Push nur noch das Image aus, wie in Azure.

```bash
gcloud run deploy audittrail-api --image=us-docker.pkg.dev/cloudrun/container/hello \
  --region=$REGION --service-account=$SA --allow-unauthenticated \
  --add-cloudsql-instances=$PROJECT:$REGION:audittrail-db \
  --set-env-vars=DB_AUTH=gcp-iam,PGHOST=/cloudsql/$PROJECT:$REGION:audittrail-db,PGDATABASE=audittrail,PGUSER=audittrail-api@$PROJECT.iam,LOG_SINK=stdout,APP_ORIGIN=https://placeholder.example \
  --set-secrets=MONITOR_WEBHOOK_TOKEN=monitor-webhook-token:latest
URL=$(gcloud run services describe audittrail-api --region=$REGION --format='value(status.url)')
gcloud run services update audittrail-api --region=$REGION --update-env-vars=APP_ORIGIN=$URL
echo $URL
```

`--allow-unauthenticated` heißt nur: Cloud Run lässt Anfragen durch. Die App prüft selbst
API-Key (Einlieferung) und Entra-Login (Dashboard).

## 6a. Login über Google Identity Platform

Der Login zieht mit nach Google, damit Azure später komplett aufgeräumt werden kann.
In der Console:

1. **Identity Platform** öffnen → **Aktivieren**.
2. **Anbieter hinzufügen** → **Google** → aktivieren, Support-E-Mail wählen → Speichern.
3. **Einstellungen → Sicherheit → Autorisierte Domains:** den Host aus `$URL` eintragen
   (ohne `https://`, z. B. `audittrail-api-xxxx.europe-west3.run.app`).
4. Rechts **Details zur Anwendungseinrichtung**: `apiKey` und `authDomain` ablesen.
   Der API-Key ist öffentlich (steht im Browser), wird aber eingeschränkt:
   **APIs & Dienste → Anmeldedaten →** den Key öffnen → Website-Einschränkung
   `https://<run-host>/*` und `https://$PROJECT.firebaseapp.com/*`, API-Einschränkung
   *Identity Toolkit API* und *Token Service API*.

```bash
gcloud run services update audittrail-api --region=$REGION \
  --update-env-vars=AUTH_PROVIDER=google,GOOGLE_PROJECT_ID=$PROJECT,GOOGLE_API_KEY=<apiKey>
```

Admin-Rolle vergeben (nach dem ersten Login der Person, in der Cloud Shell im Repo-Ordner):

```bash
python -m backend.admin grant-admin --email person@gmail.com
```

Die Person meldet sich danach ab und wieder an. Ohne diese Rolle kann man sich zwar
anmelden, sieht aber keine Audit-Daten (403), wie bei Entra ohne App-Rolle.

## 7. GitHub → Google ohne Schlüssel (Workload Identity Federation)

Eigener Deploy-Account mit genau drei Rechten: Images in dieses eine Repository schieben,
neue Revisionen ausrollen, und dabei nur den App-Service-Account verwenden.
Nur Pushes auf `main` aus `notsufferbutbutter/AuditTrail` dürfen sich anmelden.

```bash
PROJECT_NUMBER=$(gcloud projects describe $PROJECT --format='value(projectNumber)')
DEPLOYER=github-deployer@$PROJECT.iam.gserviceaccount.com

gcloud iam service-accounts create github-deployer --display-name="GitHub Actions deploy"
gcloud projects add-iam-policy-binding $PROJECT --member=serviceAccount:$DEPLOYER \
  --role=roles/run.developer --condition=None
gcloud artifacts repositories add-iam-policy-binding audittrail --location=$REGION \
  --member=serviceAccount:$DEPLOYER --role=roles/artifactregistry.writer
gcloud iam service-accounts add-iam-policy-binding $SA --member=serviceAccount:$DEPLOYER \
  --role=roles/iam.serviceAccountUser

gcloud iam workload-identity-pools create github --location=global --display-name="GitHub Actions"
gcloud iam workload-identity-pools providers create-oidc audittrail-repo --location=global \
  --workload-identity-pool=github --issuer-uri=https://token.actions.githubusercontent.com \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
  --attribute-condition="assertion.repository=='notsufferbutbutter/AuditTrail' && assertion.ref=='refs/heads/main'"
gcloud iam service-accounts add-iam-policy-binding $DEPLOYER --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/github/attribute.repository/notsufferbutbutter/AuditTrail"

echo "GCP_PROJECT=$PROJECT"
echo "GCP_WIF_PROVIDER=projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/github/providers/audittrail-repo"
echo "GCP_DEPLOY_SA=$DEPLOYER"
```

Die drei ausgegebenen Werte in GitHub eintragen: Repository → Settings → Secrets and
variables → Actions → **Variables** (keine Secrets nötig, es sind öffentliche IDs).
Ab dem nächsten Push auf `main` deployt der Job `deploy-gcp` automatisch.

## 8. Migrationen ausführen (einmalig, als postgres)

```bash
git clone https://github.com/notsufferbutbutter/AuditTrail.git && cd AuditTrail
PGADMINPW=$(openssl rand -base64 24)    # Einmal-Passwort, nirgends speichern
gcloud sql users set-password postgres --instance=audittrail-db --password="$PGADMINPW"
cloud-sql-proxy $PROJECT:$REGION:audittrail-db --port 5432 &
pip install -r requirements.txt
DATABASE_URL="postgresql://postgres:$PGADMINPW@127.0.0.1:5432/audittrail" python -m backend.migrate
psql "postgresql://postgres:$PGADMINPW@127.0.0.1:5432/audittrail" \
  -c "GRANT audittrail_app TO \"audittrail-api@$PROJECT.iam\";"
```

## 9. Cloud-Analyse: log-basierte Metrik, Alert-Policy, Webhook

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

## 10. Kosten und Account-Schutz

- Abrechnung → Budgets: Budget mit Mail bei 50 / 90 / 100 %.
- Zwei-Faktor-Anmeldung für alle Konten mit Zugriff.
- Keine Service-Account-Schlüssel (JSON-Dateien) erstellen.
- Admin-Aktivitäten stehen automatisch in den Cloud Audit Logs (Logging → Log-Explorer,
  `logName:"cloudaudit.googleapis.com%2Factivity"`).
