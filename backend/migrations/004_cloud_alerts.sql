-- 004: alerts raised by Azure Monitor (KQL alert rules) and pushed back into the app via webhook.
-- One row per Azure alert instance; "Resolved" notifications update the same row.
CREATE TABLE cloud_alerts (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    azure_alert_id    VARCHAR(400) NOT NULL UNIQUE,
    rule_name         VARCHAR(200) NOT NULL,
    severity          VARCHAR(10)  NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    monitor_condition VARCHAR(10)  NOT NULL CHECK (monitor_condition IN ('Fired', 'Resolved')),
    description       TEXT,
    application_id    VARCHAR(100),
    environment       VARCHAR(10),
    service_id        VARCHAR(100),
    actor_id          VARCHAR(200),
    dimensions        JSONB NOT NULL DEFAULT '{}'::jsonb,
    fired_at          TIMESTAMPTZ NOT NULL,
    resolved_at       TIMESTAMPTZ,
    results_link      TEXT,
    received_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cloud_alerts_list_idx ON cloud_alerts (fired_at DESC);

REVOKE ALL ON cloud_alerts FROM PUBLIC;
-- Least privilege: the app may record and close Azure alerts, but never delete them.
GRANT SELECT, INSERT, UPDATE (monitor_condition, resolved_at, updated_at) ON cloud_alerts TO audittrail_app;
