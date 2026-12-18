output "app_url" {
  description = "Public address of the app (also the Entra redirect origin)."
  value       = local.app_url
}

output "acr_login_server" {
  value = azurerm_container_registry.main.login_server
}

output "postgres_host" {
  value = azurerm_postgresql_flexible_server.main.fqdn
}

output "app_identity_name" {
  description = "Name to use in pgaadauth_create_principal and as PGUSER."
  value       = azurerm_user_assigned_identity.app.name
}

output "app_identity_principal_id" {
  description = "Object ID for pgaadauth_create_principal_with_oid."
  value       = azurerm_user_assigned_identity.app.principal_id
}

output "resource_group" {
  value = azurerm_resource_group.main.name
}
