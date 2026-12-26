output "resource_group" {
  value = azurerm_resource_group.lab.name
}

output "workspace_name" {
  value = azurerm_log_analytics_workspace.lab.name
}

output "workspace_customer_id" {
  description = "Workspace ID (GUID) used by tools/score_detections.py"
  value       = azurerm_log_analytics_workspace.lab.workspace_id
}

output "vm_name" {
  value = azurerm_windows_virtual_machine.victim.name
}

output "vm_public_ip" {
  value = azurerm_public_ip.victim.ip_address
}

output "admin_username" {
  value = var.admin_username
}

output "admin_password" {
  value     = random_password.admin.result
  sensitive = true
}

output "archive_storage_account" {
  description = "Storage account holding the long-term copy of the security tables"
  value       = azurerm_storage_account.archive.name
}

output "rdp_access" {
  value = var.rdp_access
}
