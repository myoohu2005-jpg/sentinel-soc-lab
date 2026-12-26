# ---------------------------------------------------------------------------
# Keeping the data
#
# 1. The workspace keeps 90 days of logs (included with Sentinel).
# 2. A data export rule copies security tables to a storage account as they arrive.
#    That account has versioning, 30-day soft delete, no shared keys, no public blobs,
#    and only accepts network traffic from Azure services and your IP.
#    Optionally, blobs can be made write-once (immutable) for N days.
# 3. The Azure activity log (who changed what in the subscription) is sent to Sentinel,
#    so tampering with the lab itself is recorded and detected (rule SOC-014).
# 4. Delete locks stop the workspace and archive being deleted by accident or by an
#    attacker with stolen credentials. Set protect_data = false before `terraform destroy`.
# ---------------------------------------------------------------------------

resource "random_string" "archive_suffix" {
  length  = 6
  upper   = false
  special = false
}

resource "azurerm_storage_account" "archive" {
  #checkov:skip=CKV_AZURE_206:LRS is enough for a lab archive; use GRS if you want a second region
  #checkov:skip=CKV_AZURE_33:Queue service is not used
  #checkov:skip=CKV2_AZURE_1:Microsoft-managed keys are enough for a lab; customer-managed keys need a Key Vault
  #checkov:skip=CKV2_AZURE_33:A private endpoint costs extra; access is limited by network rules instead
  #checkov:skip=CKV_AZURE_59:Network rules deny by default; only Azure trusted services (the log export) and your IP get in
  name                              = "st${var.prefix}${random_string.archive_suffix.result}"
  resource_group_name               = azurerm_resource_group.lab.name
  location                          = azurerm_resource_group.lab.location
  account_tier                      = "Standard"
  account_kind                      = "StorageV2"
  account_replication_type          = "LRS"
  min_tls_version                   = "TLS1_2"
  https_traffic_only_enabled        = true
  allow_nested_items_to_be_public   = false
  shared_access_key_enabled         = false
  infrastructure_encryption_enabled = true
  tags                              = local.tags

  blob_properties {
    versioning_enabled = true

    delete_retention_policy {
      days = 30
    }

    container_delete_retention_policy {
      days = 30
    }
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices", "Logging", "Metrics"]
    ip_rules       = [split("/", var.my_ip_cidr)[0]]
  }

  dynamic "immutability_policy" {
    for_each = var.archive_immutability_days > 0 ? [1] : []
    content {
      allow_protected_append_writes = true
      state                         = "Unlocked"
      period_since_creation_in_days = var.archive_immutability_days
    }
  }
}

resource "azurerm_log_analytics_data_export_rule" "archive" {
  name                    = "export-security-tables"
  resource_group_name     = azurerm_resource_group.lab.name
  workspace_resource_id   = azurerm_log_analytics_workspace.lab.id
  destination_resource_id = azurerm_storage_account.archive.id
  table_names             = var.export_tables
  enabled                 = true
}

# Subscription activity log -> Sentinel (AzureActivity table)
resource "azurerm_monitor_diagnostic_setting" "activity_log" {
  name                       = "${var.prefix}-activity-to-sentinel"
  target_resource_id         = "/subscriptions/${var.subscription_id}"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.lab.id

  enabled_log {
    category = "Administrative"
  }

  enabled_log {
    category = "Security"
  }

  enabled_log {
    category = "Policy"
  }

  enabled_log {
    category = "Alert"
  }
}

resource "azurerm_management_lock" "workspace" {
  count      = var.protect_data ? 1 : 0
  name       = "protect-security-logs"
  scope      = azurerm_log_analytics_workspace.lab.id
  lock_level = "CanNotDelete"
  notes      = "Security logs for the SOC lab. Set protect_data = false in Terraform before deleting."
  depends_on = [
    azurerm_sentinel_log_analytics_workspace_onboarding.lab,
    azurerm_log_analytics_saved_search.sysmon_parser,
    azurerm_log_analytics_data_export_rule.archive,
  ]
}

resource "azurerm_management_lock" "archive" {
  count      = var.protect_data ? 1 : 0
  name       = "protect-log-archive"
  scope      = azurerm_storage_account.archive.id
  lock_level = "CanNotDelete"
  notes      = "Long-term copy of the SOC lab logs. Set protect_data = false in Terraform before deleting."
}
