variable "subscription_id" {
  description = "Azure subscription ID (az account show --query id -o tsv)"
  type        = string
}

variable "prefix" {
  description = "Short name used in every resource name (lowercase letters and numbers, max 12)"
  type        = string
  default     = "soclab"

  validation {
    condition     = can(regex("^[a-z0-9]{3,12}$", var.prefix))
    error_message = "prefix must be 3-12 lowercase letters or numbers (it is part of the storage account name)."
  }
}

variable "location" {
  description = "Azure region. australiaeast keeps data in Australia, which is a nice detail for AU employers."
  type        = string
  default     = "australiaeast"
}

variable "rdp_access" {
  description = "\"none\" (default): no inbound access at all, manage the VM with az vm run-command. \"my_ip\": allow RDP from my_ip_cidr only."
  type        = string
  default     = "none"

  validation {
    condition     = contains(["none", "my_ip"], var.rdp_access)
    error_message = "rdp_access must be \"none\" or \"my_ip\"."
  }
}

variable "my_ip_cidr" {
  description = "Your public IP as a /32, e.g. 175.140.10.20/32. Used for RDP (if enabled) and for reading the log archive."
  type        = string

  validation {
    condition     = can(regex("^\\d+\\.\\d+\\.\\d+\\.\\d+/32$", var.my_ip_cidr))
    error_message = "Use your own public IP as a /32, e.g. 175.140.10.20/32. Ranges and 0.0.0.0/0 are refused."
  }
}

variable "admin_username" {
  description = "Local admin user on the VM"
  type        = string
  default     = "labadmin"
}

variable "vm_size" {
  description = "VM size. B2s is enough for Sysmon and the simulations."
  type        = string
  default     = "Standard_B2s"
}

variable "daily_quota_gb" {
  description = "Daily ingestion cap for the workspace in GB"
  type        = number
  default     = 2
}

variable "shutdown_time" {
  description = "Daily auto-shutdown time, HHMM"
  type        = string
  default     = "2300"
}

variable "shutdown_timezone" {
  description = "Windows time zone name for the shutdown schedule"
  type        = string
  default     = "Singapore Standard Time"
}

variable "budget_amount" {
  description = "Monthly budget for the lab resource group, in your billing currency"
  type        = number
  default     = 30
}

variable "alert_email" {
  description = "Where budget alerts are sent"
  type        = string
}

variable "encryption_at_host" {
  description = "Encrypt VM temp disk and caches on the host. Needs a one-time feature registration (see docs/SETUP.md)."
  type        = bool
  default     = true
}

variable "protect_data" {
  description = "Delete locks on the workspace and the log archive. Set to false and apply before terraform destroy."
  type        = bool
  default     = true
}

variable "archive_immutability_days" {
  description = "If above 0, blobs in the log archive cannot be changed or deleted for this many days (write once, read many)."
  type        = number
  default     = 0
}

variable "export_tables" {
  description = "Workspace tables copied to the storage archive"
  type        = list(string)
  default     = ["SecurityEvent", "Event", "SecurityAlert", "SecurityIncident", "AzureActivity"]
}
