terraform {
  required_version = ">= 1.5"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

locals {
  app_name = "audittrail-api"
  db_name  = "audittrail"
  app_url  = "https://${local.app_name}.${azurerm_container_app_environment.main.default_domain}"
  kql_dir  = "${path.module}/../../infra"
  # Kept in sync with the DCR stream and the Log Analytics table; the app sends exactly these fields.
  stream_name = "Custom-AuditTrail_CL"
  table_name  = "AuditTrail_CL"
  audit_columns = {
    TimeGenerated = "datetime"
    EventId       = "string"
    ApplicationId = "string"
    Environment   = "string"
    ServiceId     = "string"
    Action        = "string"
    Outcome       = "string"
    ActorType     = "string"
    ActorId       = "string"
    OccurredAt    = "datetime"
    ReceivedAt    = "datetime"
  }
  alert_dimensions = ["ApplicationId", "Environment", "ServiceId", "ActorId"]
}

# ---------------------------------------------------------------- Base

resource "azurerm_resource_group" "main" {
  name     = "audittrail-rg"
  location = var.location
  tags     = { project = "audittrail" }
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = "audittrail-logs"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

resource "azurerm_container_registry" "main" {
  name                = var.acr_name
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "Basic"
  admin_enabled       = false
}

# One identity for the app: pulls the image, logs in to PostgreSQL, writes to Log Analytics.
resource "azurerm_user_assigned_identity" "app" {
  name                = "audittrail-api-mi"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
}

resource "azurerm_role_assignment" "acr_pull" {
  scope                = azurerm_container_registry.main.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

# ---------------------------------------------------------------- PostgreSQL

resource "azurerm_postgresql_flexible_server" "main" {
  name                          = var.pg_server_name
  location                      = var.db_location
  resource_group_name           = azurerm_resource_group.main.name
  version                       = "16"
  sku_name                      = "B_Standard_B1ms"
  storage_mb                    = 32768
  backup_retention_days         = 7
  public_network_access_enabled = true

  # Entra login only: no database password exists anywhere.
  authentication {
    active_directory_auth_enabled = true
    password_auth_enabled         = false
    tenant_id                     = var.entra_tenant_id
  }

  lifecycle {
    ignore_changes = [zone]
  }
}

resource "azurerm_postgresql_flexible_server_active_directory_administrator" "admin" {
  server_name         = azurerm_postgresql_flexible_server.main.name
  resource_group_name = azurerm_resource_group.main.name
  tenant_id           = var.entra_tenant_id
  object_id           = var.db_admin_object_id
  principal_name      = var.db_admin_name
  principal_type      = "User"
}

resource "azurerm_postgresql_flexible_server_database" "main" {
  name      = local.db_name
  server_id = azurerm_postgresql_flexible_server.main.id
  charset   = "UTF8"
  collation = "en_US.utf8"
}

# Container Apps (Consumption) have no fixed outbound IP, so Azure services are allowed.
# Login still needs a valid Entra token. Target state: VNet + private endpoint (see DECISIONS.md).
resource "azurerm_postgresql_flexible_server_firewall_rule" "azure_services" {
  name             = "allow-azure-services"
  server_id        = azurerm_postgresql_flexible_server.main.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "0.0.0.0"
}

# ---------------------------------------------------------------- Log ingestion (cloud-side analysis)

resource "azurerm_log_analytics_workspace_table_custom_log" "audit" {
  name         = local.table_name
  workspace_id = azurerm_log_analytics_workspace.main.id

  # The table API spells the type "dateTime", the DCR stream declaration "datetime".
  dynamic "column" {
    for_each = local.audit_columns
    content {
      name = column.key
      type = column.value == "datetime" ? "dateTime" : column.value
    }
  }
}

resource "azurerm_monitor_data_collection_endpoint" "main" {
  name                = "audittrail-events-dce"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
}

resource "azurerm_monitor_data_collection_rule" "audit" {
  name                        = "audittrail-events-dcr"
  location                    = azurerm_resource_group.main.location
  resource_group_name         = azurerm_resource_group.main.name
  data_collection_endpoint_id = azurerm_monitor_data_collection_endpoint.main.id

  destinations {
    log_analytics {
      workspace_resource_id = azurerm_log_analytics_workspace.main.id
      name                  = "auditWorkspace"
    }
  }

  stream_declaration {
    stream_name = local.stream_name
    dynamic "column" {
      for_each = local.audit_columns
      content {
        name = column.key
        type = column.value
      }
    }
  }

  data_flow {
    streams       = [local.stream_name]
    destinations  = ["auditWorkspace"]
    output_stream = local.stream_name
    transform_kql = "source"
  }

  depends_on = [azurerm_log_analytics_workspace_table_custom_log.audit]
}

resource "azurerm_role_assignment" "ingest" {
  scope                = azurerm_monitor_data_collection_rule.audit.id
  role_definition_name = "Monitoring Metrics Publisher"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

# ---------------------------------------------------------------- Container App

resource "azurerm_container_app_environment" "main" {
  name                       = "audittrail-env"
  location                   = azurerm_resource_group.main.location
  resource_group_name        = azurerm_resource_group.main.name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
}

resource "azurerm_container_app" "api" {
  name                         = local.app_name
  container_app_environment_id = azurerm_container_app_environment.main.id
  resource_group_name          = azurerm_resource_group.main.name
  revision_mode                = "Single"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app.id]
  }

  registry {
    server   = azurerm_container_registry.main.login_server
    identity = azurerm_user_assigned_identity.app.id
  }

  secret {
    name  = "monitor-webhook-token"
    value = var.monitor_webhook_token
  }

  ingress {
    external_enabled = true
    target_port      = 8000
    transport        = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = 0
    max_replicas = 1

    container {
      name   = "api"
      image  = var.image
      cpu    = 0.5
      memory = "1Gi"

      env {
        name  = "APP_ORIGIN"
        value = local.app_url
      }
      env {
        name  = "DB_AUTH"
        value = "managed-identity"
      }
      env {
        name  = "PGHOST"
        value = azurerm_postgresql_flexible_server.main.fqdn
      }
      env {
        name  = "PGDATABASE"
        value = local.db_name
      }
      env {
        name  = "PGUSER"
        value = azurerm_user_assigned_identity.app.name
      }
      env {
        name  = "PGSSLMODE"
        value = "require"
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.app.client_id
      }
      env {
        name  = "LOG_ANALYTICS_ENDPOINT"
        value = azurerm_monitor_data_collection_endpoint.main.logs_ingestion_endpoint
      }
      env {
        name  = "LOG_ANALYTICS_DCR_ID"
        value = azurerm_monitor_data_collection_rule.audit.immutable_id
      }
      env {
        name  = "ENTRA_TENANT_ID"
        value = var.entra_tenant_id
      }
      env {
        name  = "ENTRA_FRONTEND_CLIENT_ID"
        value = var.entra_frontend_client_id
      }
      env {
        name  = "ENTRA_BACKEND_CLIENT_ID"
        value = var.entra_backend_client_id
      }
      env {
        name        = "MONITOR_WEBHOOK_TOKEN"
        secret_name = "monitor-webhook-token"
      }
    }
  }

  depends_on = [azurerm_role_assignment.acr_pull]

  # GitHub Actions rolls out new images with `az containerapp update`; Terraform must not revert them.
  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }
}

# ---------------------------------------------------------------- Monitoring

resource "azurerm_monitor_action_group" "team" {
  name                = "audittrail-team-alerts"
  resource_group_name = azurerm_resource_group.main.name
  short_name          = "audittrail"

  email_receiver {
    name                    = "team"
    email_address           = var.alert_email
    use_common_alert_schema = true
  }

  # Results of the alert rules flow back into the app and appear in the dashboard (cloud_alerts).
  webhook_receiver {
    name                    = "audittrail-app"
    service_uri             = "${local.app_url}/v1/integrations/azure-monitor?token=${var.monitor_webhook_token}"
    use_common_alert_schema = true
  }
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "failed_logins" {
  name                 = "audittrail-repeated-login-failures"
  display_name         = "AuditTrail: repeated login failures"
  description          = "Five or more failed login events for one user and service within five minutes."
  location             = azurerm_resource_group.main.location
  resource_group_name  = azurerm_resource_group.main.name
  scopes               = [azurerm_log_analytics_workspace.main.id]
  severity             = 2
  evaluation_frequency = "PT1M"
  window_duration      = "PT5M"

  auto_mitigation_enabled          = true
  workspace_alerts_storage_enabled = false

  criteria {
    query                   = file("${local.kql_dir}/repeated-login-failures.kql")
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    dynamic "dimension" {
      for_each = local.alert_dimensions
      content {
        name     = dimension.value
        operator = "Include"
        values   = ["*"]
      }
    }

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.team.id]
  }

  depends_on = [azurerm_log_analytics_workspace_table_custom_log.audit]
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "takeover" {
  name                 = "audittrail-login-success-after-failures"
  display_name         = "AuditTrail: possible account takeover"
  description          = "Successful login right after five or more failed logins for the same user and service within five minutes."
  location             = azurerm_resource_group.main.location
  resource_group_name  = azurerm_resource_group.main.name
  scopes               = [azurerm_log_analytics_workspace.main.id]
  severity             = 0
  evaluation_frequency = "PT1M"
  window_duration      = "PT5M"

  auto_mitigation_enabled          = true
  workspace_alerts_storage_enabled = false

  criteria {
    query                   = file("${local.kql_dir}/login-success-after-failures.kql")
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    dynamic "dimension" {
      for_each = local.alert_dimensions
      content {
        name     = dimension.value
        operator = "Include"
        values   = ["*"]
      }
    }

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.team.id]
  }

  depends_on = [azurerm_log_analytics_workspace_table_custom_log.audit]
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "server_errors" {
  name                 = "audittrail-server-errors"
  display_name         = "AuditTrail: server errors (5xx) or database unreachable"
  description          = "Three or more 5xx responses, failed readiness checks or database errors within five minutes."
  location             = azurerm_resource_group.main.location
  resource_group_name  = azurerm_resource_group.main.name
  scopes               = [azurerm_log_analytics_workspace.main.id]
  severity             = 1
  evaluation_frequency = "PT5M"
  window_duration      = "PT5M"

  auto_mitigation_enabled          = true
  workspace_alerts_storage_enabled = false

  criteria {
    query                   = replace(file("${local.kql_dir}/server-errors.kql"), "audittrail-api", local.app_name)
    time_aggregation_method = "Total"
    metric_measure_column   = "Errors"
    operator                = "GreaterThanOrEqual"
    threshold               = 3

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.team.id]
  }
}

resource "azurerm_consumption_budget_resource_group" "main" {
  name              = "audittrail-monthly-budget"
  resource_group_id = azurerm_resource_group.main.id
  amount            = var.monthly_budget
  time_grain        = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  notification {
    enabled        = true
    threshold      = 80
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Actual"
    contact_emails = [var.alert_email]
  }

  notification {
    enabled        = true
    threshold      = 100
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Forecasted"
    contact_emails = [var.alert_email]
  }
}
