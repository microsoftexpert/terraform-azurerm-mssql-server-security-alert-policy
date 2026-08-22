# SCOPE — terraform-azurerm-mssql-server-security-alert-policy

## Design intent

Configures Advanced Threat Protection for an Azure SQL **logical server**: which detections run, who is told
when one fires, and whether a copy of the threat-detection records is written to storage you own.

**This suite's secure-by-default rule cannot apply here, and the module says so rather than pretending
otherwise.** The provider makes `state` a *required* string enum, so there is no empty call to make safe and
no default for the module to choose. The three compensations available are all applied: the value set is
validated, the protective value is named inside the error message, and the choice is emitted as
`threat_detection_is_on` so an audit reads a boolean rather than an enum spelling.

**Its `id` is the headline output.** The sibling vulnerability-assessment resource takes *this policy's*
Resource ID as its parent — not the server's — and the provider reads the policy on that resource's create
*and* update, refusing unless the state is `Enabled`. The dependency is real, not decorative.

## In scope

- `azurerm_mssql_server_security_alert_policy` — a single resource named `this`.

## Out of scope / consumed by id

- The SQL logical server itself — consumed as a **name plus resource group**, not an ID.
- The threat-detection storage account — consumed as a blob endpoint; the storage module owns it.
- **The vulnerability assessment**, which is the other half of Microsoft Defender for SQL and is owned by the
  sibling module. Both sit inside the same per-server purchase.
- **The managed-instance equivalents**, which are separate resources with a different alert-type set and
  different argument names.

## Consumes

| Input | Type | Source module |
|---|---|---|
| `server_name` | `string` (name) | `terraform-azurerm-mssql-server` → `name` |
| `resource_group_name` | `string` (name) | the caller |
| `storage_endpoint` | `string` (https URL) | `terraform-azurerm-storage-account` → `primary_blob_endpoint` |
| `storage_account_access_key` | `string` (sensitive) | out of band — **mutually required with the endpoint** |

## 🔑 Required Azure RBAC Roles / Permissions

| Permission | Scope | Why |
|---|---|---|
| `Microsoft.Sql/servers/securityAlertPolicies/read` and `/write` | the SQL server | create, update and disable the policy |
| `SQL Security Manager` (or `Contributor`) | the SQL server | Microsoft names this as the role for managing Defender for SQL settings |

- **The Terraform principal needs no storage permission.** It supplies an endpoint and a key; the service
  does the writing.
- 🔴 **Disabling this policy breaks the sibling.** The vulnerability-assessment resource re-reads this policy
  on every update and refuses unless it is Enabled — so write access here is effectively write access to
  whether that resource can be changed at all.

## Azure Prerequisites

- The `Microsoft.Sql` resource provider registered on the subscription.
- An existing Azure SQL logical server.
- 💳 **A Microsoft Defender for SQL entitlement**, billed per server. `state = "Enabled"` is a purchase.
- For storage-backed records: a storage account whose blob endpoint **and** access key are both supplied.
- The caller configures the `provider "azurerm" { features {} }` block, auth and subscription.

## Emits

| Output | Description | Consumed by |
|---|---|---|
| `id` | Resource ID of the alert policy (first) | **`terraform-azurerm-mssql-server-vulnerability-assessment` → `server_security_alert_policy_id`** |
| `server_id` | the server's ID, derived by trimming this policy's | compositions and reviews |
| `threat_detection_is_on` | `state` as a boolean | audit |
| `enabled_alert_types` | the deny list stated positively | security review |
| `all_alert_types` | the provider's closed set of **five** | building a deny list against a checked reference |
| `this_policy_detects_nothing` | true when disabled or fully denied | security review |
| `alerts_reach_nobody_by_email` | true when no recipient is configured | operational review |
| `an_access_key_is_configured` | presence flag only — never the key | security review |
| `the_argument_names_differ_from_the_managed_instance_resource` | the spelling mismatches | migration between the two |
| `force_new_fields` | the parent reference | lifecycle review |

> No plaintext secret is emitted.

## Provider gotchas

Verified against the pinned provider schema and the provider's source at the pinned tag:

- 🔴 **`state` is REQUIRED**, and it is a string enum (`Enabled` / `Disabled`, case-sensitive) rather than the
  managed instance's optional bool.
- 🔴 **There are FIVE alert types here, not six.** `Brute_Force` is accepted by the managed-instance resource
  and refused by this one, so a deny list copied between them fails on that value.
- 🔴 **`storage_endpoint` and `storage_account_access_key` are mutually `RequiredWith`** — both or neither.
  Invisible in the binary schema.
- 🔴 **There is no credential-free storage form.** Unlike the SQL auditing policies, this resource has no
  managed-identity fallback: storage is configured with a key or not at all.
- 🔴 **`terraform destroy` does not delete the policy — it disables it.** The delete sends a policy carrying
  only the disabled state, so the endpoint, recipients and retention it had are not preserved by that call.
- 🔴 **There is no requires-import guard on create**, so an apply silently overwrites an existing policy.
- ⚠️ **The argument is `email_account_admins`**, not `email_account_admins_enabled` as on the managed
  instance.
- ⚠️ **`storage_endpoint` carries only a non-empty check** — no URL validation. The https and
  not-a-Resource-ID checks are this module's.
- ℹ️ **`resource_group_name` comes from the provider's shared schema**, which carries force-new *and*
  normalisation.
- ℹ️ **`retention_days`** defaults to 0, has no documented upper bound, and governs storage only.
- ℹ️ **No `tags`, no `location`.** All four timeouts are honoured (30/5/30/30).

## Design decisions

- Per this module suite's single-primary-resource convention, the resource is named `this`.
- **Nothing is inverted, because nothing can be**: the provider makes `state` required, so the module
  compensates rather than defaulting. That fact is emitted as
  `secure_by_default_cannot_apply_because_state_is_required`.
- The deny list's argument name is **mirrored** from the provider — a wrong value fails loudly against a
  closed enum — and its complement is **emitted positively** as `enabled_alert_types`.
- The five-versus-six alert-type difference is **named in the error message**, because the mismatch will be
  hit by someone copying from the managed-instance module.
- The mutual `RequiredWith` pairing is **mirrored at plan**, so the message can say which half is missing
  rather than deferring to a generic provider error.
- `email_addresses` refuses only the obvious mistake (no `@`); no email regex is imposed.
- The server's own ID is **derived by trimming this policy's Resource ID**, not assembled from a subscription
  looked up at plan time.
