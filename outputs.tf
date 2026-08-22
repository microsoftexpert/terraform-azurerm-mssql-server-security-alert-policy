###############################################################################
# Outputs
#
#   The Resource ID first -- and it matters more here than usual, because the
#   sibling vulnerability-assessment resource consumes THIS policy's ID rather
#   than the server's. Then the identity, then which detections are actually
#   on, then the facts a reader cannot see in the plan.
#
#   NO ACCESS KEY IS EMITTED. Presence is reported instead.
###############################################################################

locals {
  all_alert_types = [
    "Access_Anomaly",
    "Data_Exfiltration",
    "Sql_Injection",
    "Sql_Injection_Vulnerability",
    "Unsafe_Action",
  ]

  # STATE THE NEGATED FIELD POSITIVELY. `disabled_alerts` is a deny list, so
  # what a reviewer needs is its complement.
  enabled_alert_types = sort([
    for a in local.all_alert_types : a if !contains(var.disabled_alerts, a)
  ])

  is_enabled = var.state == "Enabled"

  writes_to_storage = length(compact([var.storage_endpoint])) > 0

  # SENSITIVITY IS CONTAGIOUS, INCLUDING TO SCALARS. `var.x != null` on a
  # sensitive variable is a SENSITIVE bool, and Terraform refuses to emit one.
  # The presence flag carries no part of the secret, so it is unwrapped here.
  uses_access_key = nonsensitive(var.storage_account_access_key != null)

  storage_account_host = local.writes_to_storage ? split("/", replace(trimspace(var.storage_endpoint), "https://", ""))[0] : null
  storage_account_name = local.writes_to_storage ? split(".", local.storage_account_host)[0] : null

  has_email_recipients = length(var.email_addresses) > 0 || var.email_account_admins

  # The server's own Resource ID, derived by trimming the policy's -- which is
  # `.../servers/<server>/securityAlertPolicies/<name>`.
  server_id = split("/securityAlertPolicies/", azurerm_mssql_server_security_alert_policy.this.id)[0]
}

output "id" {
  description = "Resource ID of the security alert policy, ending `/securityAlertPolicies/<name>`. THIS is what the sibling vulnerability-assessment module consumes as `server_security_alert_policy_id` -- not the server's ID -- so it is the single most important output here."
  value       = azurerm_mssql_server_security_alert_policy.this.id
}

output "server_id" {
  description = "Resource ID of the SQL logical server, derived by trimming the `/securityAlertPolicies/...` suffix from this policy's own ID. Emitted because this resource takes the server as a NAME plus a resource group, so a composition that needs the server's ID would otherwise assemble the path by hand."
  value       = local.server_id
}

output "server_name" {
  description = "Name of the SQL logical server this policy protects, as configured."
  value       = azurerm_mssql_server_security_alert_policy.this.server_name
}

output "resource_group_name" {
  description = "Resource group of the SQL server, as configured."
  value       = azurerm_mssql_server_security_alert_policy.this.resource_group_name
}

output "state" {
  description = "Whether Advanced Threat Protection is on: `Enabled` or `Disabled`. Required by the provider, so there is no module default -- read `threat_detection_is_on` for the same fact as a boolean."
  value       = azurerm_mssql_server_security_alert_policy.this.state
}

output "threat_detection_is_on" {
  description = "True when `state` is `Enabled`. Emitted as a boolean because the provider makes this a required STRING, so an audit asking \"is threat detection on across the estate?\" would otherwise be comparing enum spellings. It is also the precondition the sibling vulnerability-assessment resource checks before it will configure at all."
  value       = local.is_enabled
}

output "disabled_alert_types" {
  description = "The alert types switched OFF, sorted. Empty means every detection is on."
  value       = sort(tolist(azurerm_mssql_server_security_alert_policy.this.disabled_alerts))
}

output "enabled_alert_types" {
  description = "The alert types actually IN EFFECT, sorted -- the complement of `disabled_alerts` against the provider's closed set of FIVE. Emitted because the configured argument is a DENY list, and a reviewer asked what this server is detecting should not have to invert a list. An empty result means the policy detects nothing."
  value       = local.enabled_alert_types
}

output "all_alert_types" {
  description = "The FIVE alert types a logical server accepts, sorted: Access_Anomaly, Data_Exfiltration, Sql_Injection, Sql_Injection_Vulnerability, Unsafe_Action. Emitted so a deny list can be built against a checked reference -- and note the managed-instance resource accepts a sixth, `Brute_Force`, which is refused here."
  value       = local.all_alert_types
}

output "retention_days" {
  description = "Days of threat-detection records retained in the storage account. Zero is the provider's default and means 'not set'; it governs nothing at all when no storage account is configured."
  value       = azurerm_mssql_server_security_alert_policy.this.retention_days
}

output "storage_endpoint" {
  description = "Blob endpoint threat-detection records are written to, or null when none is configured."
  value       = azurerm_mssql_server_security_alert_policy.this.storage_endpoint
}

output "storage_account_name" {
  description = "Name of the threat-detection storage account, parsed from the leading label of the endpoint's host, or null. Emitted because the endpoint is a URL and the account name is what appears in a role assignment or an access review."
  value       = local.storage_account_name
}

output "email_addresses" {
  description = "Addresses configured to receive threat alerts, sorted."
  value       = sort(tolist(azurerm_mssql_server_security_alert_policy.this.email_addresses))
}

output "email_account_admins" {
  description = "Whether alerts are also emailed to the server's account administrators. False is the provider's default and this module keeps it. Note the managed-instance resource spells this argument `email_account_admins_enabled`."
  value       = azurerm_mssql_server_security_alert_policy.this.email_account_admins
}

###############################################################################
# Posture: facts that are consequential, invisible in state, and inferable
# from nothing else in the plan.
###############################################################################

output "secure_by_default_cannot_apply_because_state_is_required" {
  description = "Constant true, and stated plainly rather than papered over. This module suite's convention is that an empty call produces the safe resource -- but the provider makes `state` REQUIRED, so there is no empty call to make safe and no default for the module to choose. The three compensations available are all applied: the value set is validated, the PROTECTIVE value is named inside the error message, and the choice is emitted as `threat_detection_is_on` so an audit reads a boolean rather than an enum spelling."
  value       = true
}

output "a_disabled_policy_is_a_real_record_that_detects_nothing" {
  description = "Constant true. `state = \"Disabled\"` is not the same as having no policy: the record exists, appears in state and in the portal, and detects nothing. It is also exactly what a `terraform destroy` leaves behind, so 'no alert policy in the configuration' and 'no alert policy on the server' are different statements."
  value       = true
}

output "this_policy_detects_nothing" {
  description = "True when the state is Disabled, or when all five alert types have been added to the deny list. Two very different-looking configurations that both apply cleanly and both detect nothing, with no error or warning anywhere."
  value       = !local.is_enabled || length(local.enabled_alert_types) == 0
}

output "there_are_five_alert_types_here_and_six_on_a_managed_instance" {
  description = "Constant true, and the difference most likely to bite someone moving between the two resources. A logical server accepts Access_Anomaly, Data_Exfiltration, Sql_Injection, Sql_Injection_Vulnerability and Unsafe_Action. A managed instance accepts those plus `Brute_Force`. A deny list copied from the managed-instance module fails here on that one value -- loudly, at parse time, which is the safe direction for a mismatch."
  value       = true
}

output "the_storage_pair_is_mutually_required" {
  description = "Constant true, and another difference from the managed-instance resource. The provider declares `storage_endpoint` and `storage_account_access_key` each RequiredWith the other, so it is both or neither -- half a storage configuration is refused. On the managed instance a key without an endpoint was merely useless; here it does not apply at all."
  value       = true
}

output "there_is_no_credential_free_storage_option_on_this_resource" {
  description = "Constant true, and worth knowing before reaching for the pattern that works elsewhere. The SQL auditing policies fall back to the server's managed identity when a storage endpoint is given without a key; this resource does not -- storage is configured with an access key or not at all. The only way to avoid the secret here is to leave storage unconfigured and read detections in Microsoft Defender for Cloud."
  value       = true
}

output "writes_threat_records_to_storage" {
  description = "True when a storage account is configured. False does NOT mean threat detection is off -- detections are still raised in Microsoft Defender for Cloud; it means no copy of the audit records is written to storage you control, and `retention_days` governs nothing."
  value       = local.writes_to_storage
}

output "an_access_key_is_configured" {
  description = "True when `storage_account_access_key` was supplied. Emitted as a flag rather than as the value, and true here means a storage account key is sitting in this configuration's state."
  value       = local.uses_access_key
}

output "no_access_key_is_emitted_by_this_module" {
  description = "Constant true, and deliberate. Emitting the key would copy it out of this module's state and into the state of every configuration that consumed the output, for no benefit. Read it from the same place this module read it from."
  value       = true
}

output "sensitive_redacts_plan_output_it_does_not_encrypt_state" {
  description = "Constant true, and worth stating because the key carries a sensitivity marking that looks protective. Marking a value sensitive keeps it out of plan output and does nothing else: it sits in the state file in plaintext. The control that matters is an encrypted, access-controlled backend."
  value       = true
}

output "alerts_reach_nobody_by_email" {
  description = "True when no `email_addresses` are configured and `email_account_admins` is false. Detections are still recorded and visible in Microsoft Defender for Cloud, so this is a notification gap rather than a detection gap -- but it is the gap where an alert fires and nobody hears it."
  value       = !local.has_email_recipients
}

output "the_vulnerability_assessment_requires_this_policy_to_be_enabled" {
  description = "Constant true, and the reason `id` is the headline output here. The sibling server vulnerability-assessment resource takes THIS POLICY'S Resource ID as its parent -- not the server's -- and the provider reads this policy during that resource's CREATE and its UPDATE, failing with 'security alert policy for SQL server must be enabled before configuring vulnerability assessment' if the state is anything but Enabled. So disabling this policy breaks a later apply of the sibling, not just this resource."
  value       = true
}

output "advanced_threat_protection_is_billed_per_server" {
  description = "Constant true. Advanced Threat Protection is part of Microsoft Defender for SQL, whose pricing is per node -- the entire logical server, not per database -- so `state = \"Enabled\"` is a purchase as well as a control, and it covers every database on the server for that one charge."
  value       = true
}

output "the_argument_names_differ_from_the_managed_instance_resource" {
  description = "The arguments whose spelling differs between this resource and its managed-instance twin, as a map from this resource's name to the managed instance's. Emitted because these are the mismatches a copied configuration hits, and every one of them fails loudly at parse time rather than silently at apply."
  value = {
    state                = "enabled (a bool, and optional there)"
    email_account_admins = "email_account_admins_enabled"
    server_name          = "managed_instance_name"
  }
}

output "destroying_this_resource_does_not_delete_the_policy" {
  description = "Constant true, and invisible in a plan. The provider's delete does not remove the ARM record: it sends a security alert policy carrying only the disabled state and polls that to completion. So `terraform destroy` DISABLES Advanced Threat Protection and leaves the settings record behind -- and the payload carries the state and nothing else, so the endpoint, recipients and retention it had are not preserved by that call."
  value       = true
}

output "creating_this_resource_overwrites_any_existing_policy" {
  description = "Constant true. The provider's create performs no existence check -- there is no requires-import guard -- so applying this module over a server that already carries an alert policy silently overwrites it rather than demanding a `terraform import`. A clean apply is not evidence that nothing was configured before."
  value       = true
}

output "retention_applies_to_storage_only" {
  description = "Constant true. `retention_days` governs threat-detection records written to the storage account. With no storage configured it governs nothing, and the value is accepted without complaint -- which is why this is reported rather than refused."
  value       = true
}

output "one_policy_per_server" {
  description = "Constant true. The policy hangs off the server and there is no name to choose, so a second instance of this module aimed at the same server is a second configuration claiming one record."
  value       = true
}

output "force_new_fields" {
  description = "Arguments whose change REPLACES the policy: the parent reference. Pointing this module at a different server is a different record entirely."
  value       = ["server_name", "resource_group_name"]
}

output "fields_that_can_change_after_creation" {
  description = "Arguments the provider updates in place, including whether threat detection runs at all."
  value       = ["state", "disabled_alerts", "email_account_admins", "email_addresses", "retention_days", "storage_endpoint", "storage_account_access_key"]
}

output "fields_azure_returns_on_read" {
  description = "Fields the provider reads back from the service, and therefore where drift is detectable. The access key is absent: Azure does not return it."
  value       = ["state", "disabled_alerts", "email_account_admins", "email_addresses", "retention_days", "storage_endpoint"]
}

output "all_four_timeouts_are_honoured_here" {
  description = "Constant true. Create, read, update and delete each read their own deadline -- 30, 5, 30 and 30 minutes by default."
  value       = true
}

output "this_resource_supports_no_azure_resource_tags" {
  description = "Constant true. The alert policy exposes no `tags` argument and no `location`; it inherits nothing from the server. Apply tagging policy to the SQL server instead."
  value       = true
}
