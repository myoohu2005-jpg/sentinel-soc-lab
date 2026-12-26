terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id     = var.subscription_id
  storage_use_azuread = true # the archive account has shared keys turned off
}

locals {
  tags = {
    project = "sentinel-soc-lab"
    purpose = "portfolio-lab"
  }
  rdp_open = var.rdp_access == "my_ip"
}

resource "azurerm_resource_group" "lab" {
  name     = "rg-${var.prefix}"
  location = var.location
  tags     = local.tags
}

# ---------------------------------------------------------------------------
# Log Analytics + Microsoft Sentinel
# ---------------------------------------------------------------------------

resource "azurerm_log_analytics_workspace" "lab" {
  name                = "law-${var.prefix}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  sku                 = "PerGB2018"
  retention_in_days   = 90 # 90 days is included with Sentinel at no extra cost
  daily_quota_gb      = var.daily_quota_gb
  tags                = local.tags
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "lab" {
  workspace_id = azurerm_log_analytics_workspace.lab.id
}

# Parser function used by every Sysmon detection (see parsers/SysmonEvent.kql)
resource "azurerm_log_analytics_saved_search" "sysmon_parser" {
  name                       = "SysmonEvent"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.lab.id
  category                   = "SOC Lab"
  display_name               = "SysmonEvent parser"
  query                      = file("${path.module}/../parsers/SysmonEvent.kql")
  function_alias             = "SysmonEvent"
}

# ---------------------------------------------------------------------------
# Network
# Inbound: nothing is open by default. Manage the VM with `az vm run-command`,
#          which needs no open port. Set rdp_access = "my_ip" only while you need a desktop.
# Outbound: blocked for remote-access and file-sharing ports, so the lab VM cannot be
#           used to attack anyone else on the internet.
# ---------------------------------------------------------------------------

resource "azurerm_virtual_network" "lab" {
  name                = "vnet-${var.prefix}"
  address_space       = ["10.10.0.0/16"]
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags
}

resource "azurerm_subnet" "lab" {
  name                 = "snet-lab"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = ["10.10.1.0/24"]
}

resource "azurerm_network_security_group" "lab" {
  name                = "nsg-${var.prefix}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  dynamic "security_rule" {
    for_each = local.rdp_open ? [1] : []
    content {
      name                       = "allow-rdp-from-my-ip"
      priority                   = 100
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_port_range          = "*"
      destination_port_range     = "3389"
      source_address_prefix      = var.my_ip_cidr
      destination_address_prefix = "*"
    }
  }

  security_rule {
    name                       = "deny-all-other-inbound"
    priority                   = 4000
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "deny-outbound-attack-ports"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["22", "23", "25", "135", "139", "445", "1433", "3306", "3389", "5985", "5986"]
    source_address_prefix      = "*"
    destination_address_prefix = "Internet"
  }
}

resource "azurerm_subnet_network_security_group_association" "lab" {
  subnet_id                 = azurerm_subnet.lab.id
  network_security_group_id = azurerm_network_security_group.lab.id
}

# The public IP gives the VM outbound internet (Sysmon download, Azure Monitor Agent).
# Standard public IPs are closed to inbound traffic unless the NSG allows it.
resource "azurerm_public_ip" "victim" {
  name                = "pip-${var.prefix}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_network_interface" "victim" {
  #checkov:skip=CKV_AZURE_119:Public IP is for outbound only; the NSG denies all inbound unless rdp_access = "my_ip"
  name                = "nic-${var.prefix}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = azurerm_subnet.lab.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.victim.id
  }
}

# ---------------------------------------------------------------------------
# Windows "victim" VM
# ---------------------------------------------------------------------------

resource "random_password" "admin" {
  length           = 24
  special          = true
  override_special = "!#%*-_=+"
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
}

resource "azurerm_windows_virtual_machine" "victim" {
  #checkov:skip=CKV_AZURE_50:The Azure Monitor Agent extension is required to send logs to Sentinel
  name                       = "vm-${var.prefix}"
  computer_name              = "soclab-win01"
  location                   = azurerm_resource_group.lab.location
  resource_group_name        = azurerm_resource_group.lab.name
  size                       = var.vm_size
  admin_username             = var.admin_username
  admin_password             = random_password.admin.result
  network_interface_ids      = [azurerm_network_interface.victim.id]
  encryption_at_host_enabled = var.encryption_at_host
  secure_boot_enabled        = true # Trusted Launch
  vtpm_enabled               = true
  patch_mode                 = "AutomaticByPlatform"
  tags                       = local.tags

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "MicrosoftWindowsServer"
    offer     = "WindowsServer"
    sku       = "2022-datacenter-azure-edition"
    version   = "latest"
  }

  identity {
    type = "SystemAssigned"
  }
}

# Turns the VM off every night so a forgotten lab does not burn the budget
resource "azurerm_dev_test_global_vm_shutdown_schedule" "victim" {
  virtual_machine_id    = azurerm_windows_virtual_machine.victim.id
  location              = azurerm_resource_group.lab.location
  enabled               = true
  daily_recurrence_time = var.shutdown_time
  timezone              = var.shutdown_timezone

  notification_settings {
    enabled = false
  }
}

# ---------------------------------------------------------------------------
# Azure Monitor Agent + data collection rule
# ---------------------------------------------------------------------------

resource "azurerm_virtual_machine_extension" "ama" {
  name                       = "AzureMonitorWindowsAgent"
  virtual_machine_id         = azurerm_windows_virtual_machine.victim.id
  publisher                  = "Microsoft.Azure.Monitor"
  type                       = "AzureMonitorWindowsAgent"
  type_handler_version       = "1.0"
  auto_upgrade_minor_version = true
  automatic_upgrade_enabled  = true
}

resource "azurerm_monitor_data_collection_rule" "lab" {
  name                = "dcr-${var.prefix}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  kind                = "Windows"
  tags                = local.tags

  destinations {
    log_analytics {
      workspace_resource_id = azurerm_log_analytics_workspace.lab.id
      name                  = "law"
    }
  }

  data_flow {
    streams      = ["Microsoft-SecurityEvent"]
    destinations = ["law"]
  }

  data_flow {
    streams      = ["Microsoft-Event"]
    destinations = ["law"]
  }

  data_sources {
    windows_event_log {
      name           = "security-all"
      streams        = ["Microsoft-SecurityEvent"]
      x_path_queries = ["Security!*"]
    }

    windows_event_log {
      name    = "sysmon-powershell-defender"
      streams = ["Microsoft-Event"]
      x_path_queries = [
        "Microsoft-Windows-Sysmon/Operational!*",
        "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=4104)]]",
        "Microsoft-Windows-Windows Defender/Operational!*",
      ]
    }
  }

  # SecurityEvent needs the Sentinel solution on the workspace first
  depends_on = [azurerm_sentinel_log_analytics_workspace_onboarding.lab]
}

resource "azurerm_monitor_data_collection_rule_association" "victim" {
  name                    = "dcra-${var.prefix}"
  target_resource_id      = azurerm_windows_virtual_machine.victim.id
  data_collection_rule_id = azurerm_monitor_data_collection_rule.lab.id
  depends_on              = [azurerm_virtual_machine_extension.ama]
}

# ---------------------------------------------------------------------------
# Budget alert on the resource group
# ---------------------------------------------------------------------------

resource "azurerm_consumption_budget_resource_group" "lab" {
  name              = "budget-${var.prefix}"
  resource_group_id = azurerm_resource_group.lab.id
  amount            = var.budget_amount
  time_grain        = "Monthly"

  time_period {
    start_date = formatdate("YYYY-MM-01'T'00:00:00Z", timestamp())
  }

  notification {
    enabled        = true
    threshold      = 50
    operator       = "GreaterThan"
    contact_emails = [var.alert_email]
  }

  notification {
    enabled        = true
    threshold      = 90
    operator       = "GreaterThan"
    contact_emails = [var.alert_email]
  }

  lifecycle {
    ignore_changes = [time_period]
  }
}
