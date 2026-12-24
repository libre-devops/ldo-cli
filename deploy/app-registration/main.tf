# The app registration ldo signs in as when a profile has auth = "interactive" or "device-code"
# (docs/authentication.md): a public client with a localhost redirect, no secret, and delegated
# permissions only, so it can never do more than the person signed in. Admin consent is given for
# every user, which takes an Application Administrator, a Cloud Application Administrator or a
# Global Administrator.

locals {
  # Microsoft Graph's permissions, by area of the tool: what its commands need to read, and what they
  # need when the area is in write_areas too. Both lists are complete, so the app never holds the Read
  # and the ReadWrite form of one permission. tests/project/test_app_registration.py holds each area
  # against the list in the code.
  graph = {
    copilot = { # copilot apps
      read  = ["AppCatalog.Read.All"]
      write = ["AppCatalog.ReadWrite.All"]
    }
    defender = { # xdr incidents, detections, hunt, timeline and pivot, and graph hunt
      read  = ["CustomDetection.Read.All", "SecurityIncident.Read.All", "ThreatHunting.Read.All"]
      write = ["CustomDetection.Read.All", "SecurityIncident.ReadWrite.All", "ThreatHunting.Read.All"]
    }
    entra = { # entra, and looking somebody or something up by name for another command
      read = ["AuditLog.Read.All", "Directory.Read.All", "Policy.Read.All", "RoleEligibilitySchedule.Read.Directory"]
    }
    intune = { # intune, and --intune and --compliant on other commands
      read = ["DeviceManagementManagedDevices.Read.All"]
    }
    messages = { # news and planner
      read  = ["ServiceMessage.Read.All", "Tasks.Read"]
      write = ["ServiceMessage.Read.All", "Tasks.ReadWrite"]
    }
    pim = { # pim, for Entra roles and groups
      read = [
        "Group.ReadBasic.All", # the groups' names
        "PrivilegedAssignmentSchedule.Read.AzureADGroup",
        "PrivilegedEligibilitySchedule.Read.AzureADGroup",
        "RoleManagement.Read.Directory", # the roles, their names and their settings
        "RoleManagementPolicy.Read.AzureADGroup",
      ]
      write = [
        "Group.ReadBasic.All",
        "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
        "PrivilegedEligibilitySchedule.Read.AzureADGroup",
        "RoleAssignmentSchedule.ReadWrite.Directory",
        "RoleManagement.Read.Directory",
        "RoleManagementPolicy.Read.AzureADGroup",
      ]
    }
  }

  # Other first-party APIs, by their well-known app ids, in the same way. Azure Resource Manager and
  # Key Vault have one permission each, for everything the person may do there: neither has one that
  # only reads.
  apis = {
    azure = { # azure, logicapp, pim for Azure roles, and naming a workspace for logs
      client_id = "797f4846-ba00-4fd7-ba43-dac1f8f63013"
      read      = ["user_impersonation"]
    }
    defender_for_endpoint = { # xdr machines, alerts, vulns, indicators and stale, and --endpoint
      client_id = "fc780465-2017-40d4-a0c5-307022471b92"
      read      = ["AdvancedQuery.Read", "Alert.Read", "Machine.Read", "Vulnerability.Read"]
      write     = ["AdvancedQuery.Read", "Alert.Read", "Machine.Read", "Ti.ReadWrite", "Vulnerability.Read"]
    }
    key_vault = { # keyvault
      client_id = "cfa8b339-82a2-471a-a3c9-0fc0be7a4093"
      read      = ["user_impersonation"]
    }
    log_analytics = { # logs
      client_id = "ca7f3f0b-7d91-482c-8e09-c5d840d0eac5"
      read      = ["Data.Read"]
    }
  }

  # A sign-in needs these of any app. Asking for them here puts them in the admin consent, so nobody
  # is asked for their own.
  sign_in = ["User.Read", "offline_access", "openid", "profile"]

  chosen_graph = setunion(local.sign_in, var.other_graph_permissions, flatten([
    for area, needs in local.graph : contains(var.write_areas, area) ? needs.write : needs.read
    if contains(var.areas, area)
  ]))

  chosen_apis = {
    for area, needs in local.apis : area => {
      client_id = needs.client_id
      scopes    = contains(var.write_areas, area) ? needs.write : needs.read
    } if contains(var.areas, area)
  }
}

# The tenant this state belongs to. In another tenant the app would not be found, and Terraform would
# take it for deleted, forget it and make a second one, so a plan there fails instead.
resource "terraform_data" "tenant" {
  input = var.tenant_id

  lifecycle {
    ignore_changes = [input]

    postcondition {
      condition     = self.output == var.tenant_id
      error_message = "This state holds the app of tenant ${self.output}, and tenant_id is ${var.tenant_id}. Give each tenant a state file of its own (terraform init -reconfigure -backend-config=\"path=<file>\")."
    }
  }
}

# For the check on other_graph_permissions.
data "azuread_service_principal" "graph" {
  client_id = "00000003-0000-0000-c000-000000000000"
}

data "azuread_service_principal" "api" {
  for_each  = local.chosen_apis
  client_id = each.value.client_id
}

module "app_registration" {
  source  = "libre-devops/service-principal/azuread"
  version = "~> 4.2"

  service_principals = {
    # The state knows the app by this key, so another key is another app with another client id.
    app = {
      display_name = var.name
      description  = "The ldo command line tool's sign-in: a public client with delegated permissions only."
      notes        = "Managed by Terraform (deploy/app-registration). No secret: ldo signs in as the person."

      sign_in_audience               = "AzureADMyOrg"
      fallback_public_client_enabled = true
      redirect_uris                  = { PublicClient = ["http://localhost"] }

      microsoft_graph_delegated_scopes    = local.chosen_graph
      microsoft_graph_grant_admin_consent = true

      api_permissions = {
        for area, needs in local.chosen_apis : area => {
          api_client_id = needs.client_id
          scope_ids     = [for s in needs.scopes : data.azuread_service_principal.api[area].oauth2_permission_scope_ids[s]]
        }
      }

      # Admin consent for the other APIs, for every user in the tenant.
      delegated_permission_grants = {
        for area, needs in local.chosen_apis : area => {
          resource_service_principal_object_id = data.azuread_service_principal.api[area].object_id
          claim_values                         = needs.scopes
        }
      }
    }
  }
}
