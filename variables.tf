###############################################################################
# Inputs -- azurerm_mssql_server_security_alert_policy
#
#   Advanced Threat Protection for an Azure SQL LOGICAL SERVER. It is the twin
#   of the managed-instance alert policy and differs from it in five ways that
#   matter, each read from the pinned provider source:
#
#   1. `state` IS REQUIRED HERE, and it is a STRING enum rather than a bool.
#      This suite's secure-by-default rule therefore cannot apply -- there is no
#      empty call to make safe. The module compensates: it validates the value
#      set, NAMES THE PROTECTIVE VALUE IN THE ERROR MESSAGE, and emits the
#      choice as a flag.
#
#   2. THERE ARE FIVE ALERT TYPES, NOT SIX. The managed-instance resource
#      accepts `Brute_Force`; this one does not. Copying a deny list between
#      them fails on that value.
#
#   3. THE ARGUMENT IS `email_account_admins`, not `email_account_admins_enabled`
#      as on the managed instance. Same idea, different spelling.
#
#   4. THE TWO STORAGE ARGUMENTS ARE MUTUALLY REQUIRED. The provider declares
#      each `RequiredWith` the other, so it is both or neither -- unlike the
#      managed-instance resource, where the key alone was merely useless.
#
#   5. DESTROY IS A DISABLE. The provider's delete sends a policy carrying only
#      the disabled state; the ARM record remains.
###############################################################################

variable "server_name" {
  description = <<-EOT
    Name of the Azure SQL logical server this alert policy protects. REQUIRED and FORCE-NEW.

    IT IS A NAME, NOT A RESOURCE ID. This resource takes the server's name and resource group separately.
    The sibling vulnerability-assessment resource takes neither -- it takes this policy's own Resource ID,
    which this module emits as `id`.

    THE PROVIDER'S RULE IS lowercase letters, digits and hyphens, not starting or ending with a hyphen, at
    most 63 characters. This module mirrors it exactly.
  EOT
  type        = string

  validation {
    condition     = can(regex("^[0-9a-z]([-0-9a-z]{0,61}[0-9a-z])?$", var.server_name))
    error_message = "server_name can contain only lowercase letters, numbers and '-', cannot start or end with '-', and cannot exceed 63 characters. This mirrors the provider's own check. If you passed a Resource ID, pass the server's NAME instead -- this resource takes a name and a resource group."
  }
}

variable "resource_group_name" {
  description = <<-EOT
    Resource group containing the SQL logical server. REQUIRED and FORCE-NEW.

    THE PROVIDER NORMALISES IT. This argument comes from the provider's shared resource-group schema, which
    carries both the force-new marking and a normalisation step, so a differently-cased value is not a diff.
  EOT
  type        = string

  validation {
    condition     = length(trimspace(var.resource_group_name)) > 0 && !startswith(var.resource_group_name, "/")
    error_message = "resource_group_name must be a resource group NAME, not a Resource ID -- it cannot be empty and cannot begin with '/'. Pass the group's name, such as \"rg-data-platform\"."
  }
}

variable "state" {
  description = <<-EOT
    Whether Advanced Threat Protection is on. REQUIRED -- there is no default, because the provider does not
    give one.

    THIS SUITE'S SECURE-BY-DEFAULT RULE CANNOT APPLY HERE, and saying so is better than pretending otherwise.
    The rule is that an empty call should produce the safe resource; the provider makes this argument
    required, so there is no empty call. The module compensates in the three ways available to it: the value
    set is validated, the PROTECTIVE value is named in the error message, and the choice is emitted as a flag
    an audit can read.

      "Enabled"   -- threat detection runs. This is the protective value.
      "Disabled"  -- the policy exists and detects nothing.

    THE CHECK IS CASE-SENSITIVE, so `enabled` and `ENABLED` are both refused by the provider.

    "Disabled" IS NOT THE SAME AS ABSENT. A disabled policy is a real record that appears in state and in the
    portal while detecting nothing -- and it is also what a `terraform destroy` leaves behind.

    IT IS BILLED WHEN ENABLED. Advanced Threat Protection is part of Microsoft Defender for SQL, priced per
    server rather than per database, so enabling it is a purchase as well as a control.

    THE SIBLING VULNERABILITY ASSESSMENT REFUSES TO CONFIGURE unless this is "Enabled" -- the provider reads
    this policy during that resource's create AND update and fails if the state is anything else.
  EOT
  type        = string

  validation {
    condition     = contains(["Enabled", "Disabled"], var.state)
    error_message = "state must be exactly \"Enabled\" or \"Disabled\" -- the provider's check is CASE-SENSITIVE, so \"enabled\" is refused. \"Enabled\" is the PROTECTIVE value: it is what runs threat detection, and it is what the sibling vulnerability-assessment resource requires before it will configure at all."
  }
}

variable "disabled_alerts" {
  description = <<-EOT
    Alert types to SWITCH OFF. OPTIONAL, defaulting to an empty set, which leaves every detection on.

    READ THE NAME CAREFULLY: THIS IS A DENY LIST. Adding a value here disables that detection, so the empty
    default is the secure one and every entry is a deliberate reduction in coverage. This module mirrors the
    provider's argument name -- a wrong value fails loudly against a closed enum -- and emits the complement
    positively as the `enabled_alert_types` output.

    THERE ARE FIVE LEGAL VALUES HERE, NOT SIX. This is the difference that catches people moving between the
    server and managed-instance resources:
      Sql_Injection                 -- a statement pattern consistent with SQL injection
      Sql_Injection_Vulnerability   -- an application vulnerability enabling injection
      Access_Anomaly                -- access from an unusual location, data centre or principal
      Data_Exfiltration            -- an unusual volume of data leaving the server
      Unsafe_Action                -- a potentially harmful administrative action

    `Brute_Force` IS ACCEPTED BY THE MANAGED-INSTANCE RESOURCE AND REFUSED HERE. A deny list copied from that
    module fails on exactly that value, which is the safe direction for a mismatch -- loudly, at parse time.

    THE UNDERSCORES AND CAPITALISATION ARE EXACT, and the provider's check is case-sensitive.
  EOT
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for a in var.disabled_alerts : contains([
        "Sql_Injection", "Sql_Injection_Vulnerability", "Access_Anomaly",
        "Data_Exfiltration", "Unsafe_Action",
      ], a)
    ])
    error_message = "a disabled_alerts entry is not a legal alert type for a LOGICAL SERVER. The provider enforces a closed, case-sensitive set of FIVE: Sql_Injection, Sql_Injection_Vulnerability, Access_Anomaly, Data_Exfiltration, Unsafe_Action. Note Brute_Force is accepted by the MANAGED INSTANCE resource and refused here -- a deny list copied from that module fails on it. Remember this argument is a DENY list: an entry here turns that detection OFF."
  }
}

variable "email_account_admins" {
  description = <<-EOT
    Whether alerts are emailed to the server's account administrators. OPTIONAL, defaulting to `false` -- the
    provider's own default, kept here.

    NOTE THE ARGUMENT NAME. The managed-instance resource spells this `email_account_admins_enabled`; this
    one drops the suffix. Same idea, and a configuration copied between them fails on the name -- loudly,
    which is the safe direction.

    THIS DEFAULT IS KEPT RATHER THAN INVERTED, because who should receive a security alert is an
    organisational decision rather than a safe-versus-unsafe one. Turning it on mails whoever holds the admin
    role at the time, which may not be the security team.

    A POLICY WITH NO RECIPIENTS STILL RECORDS ALERTS. Detections appear in Microsoft Defender for Cloud
    whether or not anyone is emailed, so leaving this false with an empty `email_addresses` is a notification
    gap rather than a detection gap. The module reports that combination.
  EOT
  type        = bool
  default     = false
}

variable "email_addresses" {
  description = <<-EOT
    Addresses that receive threat alerts. OPTIONAL, defaulting to an empty set.

    THE PROVIDER DOES NOT VALIDATE THESE AS EMAIL ADDRESSES -- the element carries no check at all. This
    module refuses only the obvious mistake, a value with no `@` in it, and leaves address syntax to the
    service rather than imposing a regex that could reject a legal address.

    NOBODY IS EMAILED BY DEFAULT. With this empty and `email_account_admins` false, detections are recorded
    but no one is told -- see the `alerts_reach_nobody_by_email` output.
  EOT
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for e in var.email_addresses : length(trimspace(e)) > 0 && strcontains(e, "@")
    ])
    error_message = "an email_addresses entry is empty or contains no '@'. Only that obvious mistake is refused: the provider applies no check of its own here, and this module will not impose an email regex that could reject a legal address."
  }
}

variable "retention_days" {
  description = <<-EOT
    Days of threat-detection audit records to keep IN THE STORAGE ACCOUNT. OPTIONAL, defaulting to `0` -- the
    provider's own default.

    ZERO IS THE PROVIDER'S DEFAULT AND MEANS "NOT SET" rather than "keep nothing". The module keeps it rather
    than inventing a retention policy; how long a security record must be kept is a records-management
    decision.

    IT GOVERNS STORAGE ONLY, and only when a storage account is configured. With none, this argument governs
    nothing at all -- which the module reports rather than refuses, since setting it early is harmless.

    THE PROVIDER'S ONLY CHECK IS THAT IT IS NOT NEGATIVE. There is no documented upper bound, so none is
    invented here.
  EOT
  type        = number
  default     = 0

  validation {
    condition     = var.retention_days == floor(var.retention_days) && var.retention_days >= 0
    error_message = "retention_days must be a whole number of days and cannot be negative -- the provider's own rule. There is no documented upper bound, so this module does not invent one. Note it governs records written to the STORAGE ACCOUNT only."
  }
}

variable "storage_endpoint" {
  description = <<-EOT
    Blob endpoint of the storage account that holds threat-detection audit records, such as
    `https://myaccount.blob.core.windows.net`. OPTIONAL -- but see the pairing rule below.

    IT AND THE ACCESS KEY ARE MUTUALLY REQUIRED. The provider declares each `RequiredWith` the other, so this
    is both or neither. That differs from the managed-instance resource, where a key without an endpoint was
    merely useless; here the provider refuses the half-configuration outright, and this module mirrors that
    at plan so the message can say which half is missing.

    THE PROVIDER ONLY CHECKS THAT IT IS NOT EMPTY -- there is no URL validation on this argument, so
    `not-a-url` is accepted at plan and rejected only by Azure. This module refuses the probable mistake, a
    Resource ID passed where an endpoint is wanted, and requires an https scheme; it does not claim a check
    the provider does not perform.

    IT IS AN ENDPOINT, NOT A CONTAINER PATH. The sibling vulnerability-assessment resource wants a full
    container path instead, so the correct value for one is the wrong value for the other.
  EOT
  type        = string
  default     = null

  validation {
    condition = alltrue([
      for e in compact([var.storage_endpoint]) : startswith(e, "https://") && !startswith(e, "/subscriptions/")
    ])
    error_message = "storage_endpoint must be an https URL such as https://myaccount.blob.core.windows.net, and must not be a Resource ID. The PROVIDER checks only that this is non-empty -- it applies no URL validation at all -- so this check is the module's. Note it wants the blob ENDPOINT, not a container path: the sibling vulnerability-assessment resource is the one that wants a container path."
  }

  validation {
    # MIRRORS the provider's RequiredWith pairing, PLACED on the endpoint so
    # the message can name the missing half. A validation may attach to only
    # one variable, so the rule is written once and references the key
    # one-directionally.
    condition = (
      (var.storage_endpoint == null) == (var.storage_account_access_key == null)
    )
    error_message = "storage_endpoint and storage_account_access_key must be supplied TOGETHER or not at all -- the provider declares each RequiredWith the other, so half a storage configuration is refused. Supply both to write threat-detection records to your own storage, or neither to leave detections in Microsoft Defender for Cloud only."
  }
}

variable "storage_account_access_key" {
  description = <<-EOT
    Access key for the threat-detection storage account. OPTIONAL, and mutually required with
    `storage_endpoint`.

    IT LIVES IN STATE. The argument is marked sensitive, which redacts plan output and DOES NOT ENCRYPT
    STATE -- the key sits in the state file in plaintext, and in the state of every configuration that reads
    this module's state.

    THERE IS NO CREDENTIAL-FREE FORM ON THIS RESOURCE. Unlike the SQL auditing policies, which fall back to
    the server's managed identity when no key is supplied, storage here is configured with a key or not at
    all. The only way to avoid the secret is to leave storage unconfigured and read detections in Microsoft
    Defender for Cloud.

    THE PROVIDER REJECTS AN EMPTY STRING via its own non-empty check, and this module mirrors it.
  EOT
  type        = string
  sensitive   = true
  default     = null

  validation {
    condition = alltrue([
      for k in [var.storage_account_access_key] : length(trimspace(k)) > 0 if k != null
    ])
    error_message = "storage_account_access_key is empty or whitespace, which the provider's own non-empty check rejects. Omit the argument entirely -- and remember it must be omitted together with storage_endpoint, since the provider requires each with the other."
  }
}

###############################################################################
# Universal tail
#   azurerm_mssql_server_security_alert_policy exposes NO `tags` argument and
#   no `location` -- confirmed field by field against the pinned schema. Tag the
#   SQL server instead.
###############################################################################

variable "timeouts" {
  description = <<-EOT
    Operation deadlines. OPTIONAL; the provider's own defaults here are 30 minutes to create, 5 minutes to
    read, 30 minutes to update and 30 minutes to delete.

    ALL FOUR ARE REAL ON THIS RESOURCE. Each operation reads the deadline it should.

    THE DELETE DEADLINE GOVERNS A DISABLE. The provider's delete does not remove anything -- it sends a
    policy carrying only the disabled state and polls that to completion.

    AN UNDECLARED KEY IS SILENTLY DISCARDED. Terraform's object-type conversion drops attributes this type
    does not declare, without any error, so a misspelled key simply does nothing.
  EOT
  type = object({
    create = optional(string)
    read   = optional(string)
    update = optional(string)
    delete = optional(string)
  })
  default = null
}
