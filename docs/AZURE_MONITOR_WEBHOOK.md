# Azure Monitor → AuditTrail (Webhook)

Azure Monitor analysiert die Daten in Log Analytics mit KQL-Warnregeln
(`audittrail-repeated-login-failures`, `audittrail-login-success-after-failures`,
`audittrail-server-errors`). Die Aktionsgruppe `audittrail-team-alerts` schickt jeden Alert
per E-Mail **und** per Webhook an `POST /v1/integrations/azure-monitor`. Die App speichert ihn
in der Tabelle `cloud_alerts`. Im Dashboard steht er unter „Azure Monitor alerts“.

Ablauf: Event → AuditTrail_CL → KQL-Regel (Cloud-Dienst) → Aktionsgruppe → Webhook → cloud_alerts → Dashboard

## Sicherheit
- Webhooks von Aktionsgruppen können keine eigenen Header senden. Deshalb weist sich Azure mit
  einem zufälligen Token aus, mindestens 32 Zeichen lang, als `?token=...`. Der Vergleich läuft
  in konstanter Zeit (`hmac.compare_digest`).
- Das Token steht nur im Container-App-Secret `monitor-webhook-token` und in der Aktionsgruppe,
  nie im Repository. Ohne Token ist der Endpunkt aus und antwortet mit 404.
- Die Request-Logs der App schreiben nur den Pfad, nicht die Query, also auch nicht das Token.
- Die App-Rolle darf `cloud_alerts` lesen, einfügen und den Status ändern. Löschen darf sie nicht.
- Ausbaustufe: „Secure Webhook“ mit Entra-ID-Token statt Shared Secret.

## Einrichtung
Siehe Migration `004_cloud_alerts.sql` und den Parameter `alertWebhookUrl` in `infra/log-analytics.bicep`.
