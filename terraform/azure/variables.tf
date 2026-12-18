variable "subscription_id" {
  description = "Azure subscription that will hold the resources. Required explicitly so Terraform never uses a different default subscription."
  type        = string
}

variable "location" {
  description = "Region for all resources except the database."
  type        = string
  default     = "germanywestcentral"
}

variable "db_location" {
  description = "Region of the PostgreSQL server (it can differ because of regional capacity limits)."
  type        = string
  default     = "northeurope"
}

variable "acr_name" {
  description = "Globally unique registry name: 5-50 lowercase letters and digits."
  type        = string
}

variable "pg_server_name" {
  description = "Globally unique PostgreSQL server name."
  type        = string
}

variable "image" {
  description = "Full image reference, e.g. <acr_name>.azurecr.io/audittrail:bootstrap. Push it before the full apply (see README)."
  type        = string
}

variable "db_admin_object_id" {
  description = "Object ID of the Entra user or group that administers the database (runs migrations and creates the app login)."
  type        = string
}

variable "db_admin_name" {
  description = "Display name or e-mail of that Entra administrator."
  type        = string
}

variable "alert_email" {
  description = "Receives monitoring alerts and budget warnings."
  type        = string
}

variable "monitor_webhook_token" {
  description = "Shared secret for the Azure Monitor webhook (min. 32 characters). Generate with: openssl rand -hex 32"
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.monitor_webhook_token) >= 32
    error_message = "The webhook token must be at least 32 characters long."
  }
}

# Entra app registration: created manually (see DECISIONS.md). These IDs are public identifiers.
variable "entra_tenant_id" {
  type    = string
  default = "0765b62a-fce8-4923-8bf6-390ec4b8308e"
}

variable "entra_frontend_client_id" {
  type    = string
  default = "0cb0559f-af7b-4744-a42f-181a5b118aa6"
}

variable "entra_backend_client_id" {
  type    = string
  default = "072934a6-6fa6-4a83-b2ef-ed86d55e6803"
}

variable "monthly_budget" {
  description = "Monthly budget of the resource group in the billing currency."
  type        = number
  default     = 20
}

variable "budget_start_date" {
  description = "First day of a month, RFC 3339."
  type        = string
  default     = "2026-12-01T00:00:00Z"
}
