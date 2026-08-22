###############################################################################
# azurerm_mssql_server_security_alert_policy
#
#   A single keystone record named `this`, per this module suite's
#   standalone-module convention. There is one alert policy per logical server,
#   so there is no name argument for the policy itself.
#
#   One rendering decision is load-bearing: THE STORAGE PAIR PASSES THROUGH AS
#   NULL WHEN UNSET, never as empty strings. The provider declares each of the
#   two arguments `RequiredWith` the other, so a half-configuration is refused
#   outright -- and an empty string is a value, not an absence.
###############################################################################

resource "azurerm_mssql_server_security_alert_policy" "this" {
  resource_group_name = var.resource_group_name
  server_name         = var.server_name

  # REQUIRED by the provider -- there is no empty call to make safe here.
  # "Enabled" is the protective value.
  state = var.state

  # A DENY list, and FIVE legal values on a logical server -- Brute_Force
  # belongs to the managed-instance resource and is refused here.
  disabled_alerts = var.disabled_alerts

  email_account_admins = var.email_account_admins
  email_addresses      = var.email_addresses

  # Storage-only, and only when a storage account is configured.
  retention_days = var.retention_days

  # Mutually required: both or neither.
  storage_endpoint           = var.storage_endpoint
  storage_account_access_key = var.storage_account_access_key

  dynamic "timeouts" {
    for_each = var.timeouts == null ? [] : [var.timeouts]

    content {
      create = try(timeouts.value.create, null)
      read   = try(timeouts.value.read, null)
      update = try(timeouts.value.update, null)
      delete = try(timeouts.value.delete, null)
    }
  }
}
