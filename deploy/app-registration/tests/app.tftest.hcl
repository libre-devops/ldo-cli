# What a plan would make, with the azuread provider mocked, so nothing signs in anywhere:
#   terraform init -backend=false && terraform test
#
# The permissions of each area are held against the code by tests/project/test_app_registration.py.
# Here is what the variables do with them.

mock_provider "azuread" {
  mock_data "azuread_application_published_app_ids" {
    defaults = { result = { MicrosoftGraph = "00000003-0000-0000-c000-000000000000" } }
  }

  # Every permission main.tf may ask for, of any API, and one that only other_graph_permissions does.
  mock_data "azuread_service_principal" {
    defaults = {
      object_id = "0a0a0a0a-0b0b-0c0c-0d0d-0e0e0e0e0e0e"
      oauth2_permission_scope_ids = {
        for name in [
          "AdvancedQuery.Read", "Alert.Read", "AppCatalog.Read.All", "AppCatalog.ReadWrite.All", "AuditLog.Read.All",
          "CustomDetection.Read.All", "Data.Read", "DeviceManagementManagedDevices.Read.All", "Directory.Read.All",
          "Group.ReadBasic.All", "Machine.Read", "Mail.Read", "Policy.Read.All",
          "PrivilegedAssignmentSchedule.Read.AzureADGroup", "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
          "PrivilegedEligibilitySchedule.Read.AzureADGroup", "RoleAssignmentSchedule.ReadWrite.Directory",
          "RoleEligibilitySchedule.Read.Directory", "RoleManagement.Read.Directory",
          "RoleManagementPolicy.Read.AzureADGroup", "SecurityIncident.Read.All", "SecurityIncident.ReadWrite.All",
          "ServiceMessage.Read.All", "Tasks.Read", "Tasks.ReadWrite", "ThreatHunting.Read.All", "Ti.ReadWrite",
          "User.Read", "Vulnerability.Read", "offline_access", "openid", "profile", "user_impersonation",
        ] : name => "00000000-0000-0000-0000-000000000000"
      }
    }
  }

  mock_resource "azuread_application_registration" {
    defaults = {
      id        = "/applications/11111111-1111-1111-1111-111111111111"
      client_id = "22222222-2222-2222-2222-222222222222"
    }
  }

  mock_resource "azuread_service_principal" {
    defaults = { object_id = "33333333-3333-3333-3333-333333333333" }
  }
}

variables {
  tenant_id = "44444444-4444-4444-4444-444444444444"
}

run "by_default_it_only_reads" {
  command = plan

  assert {
    condition     = keys(output.permissions) == ["microsoft_graph"]
    error_message = "By default the app asks for Microsoft Graph and nothing else."
  }

  assert {
    condition     = !anytrue([for name in output.permissions.microsoft_graph : strcontains(name, "Write")])
    error_message = "By default the app asks for nothing that changes anything."
  }
}

run "one_area_asks_for_its_own_and_the_sign_in" {
  command = plan

  variables {
    areas = ["messages"]
  }

  assert {
    condition = jsonencode(output.permissions) == jsonencode({
      microsoft_graph = ["ServiceMessage.Read.All", "Tasks.Read", "User.Read", "offline_access", "openid", "profile"]
    })
    error_message = "The messages area reads the Message Center and Planner, and that is all."
  }
}

run "writing_replaces_the_read_form" {
  command = plan

  variables {
    areas       = ["defender_for_endpoint", "messages"]
    write_areas = ["defender_for_endpoint", "messages"]
  }

  assert {
    condition = jsonencode(output.permissions) == jsonencode({
      defender_for_endpoint = ["AdvancedQuery.Read", "Alert.Read", "Machine.Read", "Ti.ReadWrite", "Vulnerability.Read"]
      microsoft_graph       = ["ServiceMessage.Read.All", "Tasks.ReadWrite", "User.Read", "offline_access", "openid", "profile"]
    })
    error_message = "write_areas gives each area its write list, in place of its read list."
  }
}

run "writing_in_one_area_leaves_the_others_reading" {
  command = plan

  variables {
    write_areas = ["pim"]
  }

  assert {
    condition = [for name in output.permissions.microsoft_graph : name if strcontains(name, "Write")] == [
      "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup", "RoleAssignmentSchedule.ReadWrite.Directory",
    ]
    error_message = "Only pim may change something."
  }
}

run "every_area" {
  command = plan

  variables {
    areas       = ["azure", "copilot", "defender", "defender_for_endpoint", "entra", "intune", "key_vault", "log_analytics", "messages", "pim"]
    write_areas = ["copilot", "defender", "defender_for_endpoint", "messages", "pim"]
  }

  assert {
    condition     = keys(output.permissions) == ["azure", "defender_for_endpoint", "key_vault", "log_analytics", "microsoft_graph"]
    error_message = "Each API whose area is chosen is asked for."
  }

  # Holding both forms of a permission would mean the lists had been added up.
  assert {
    condition = length(setintersection(output.permissions.microsoft_graph, [
      for name in output.permissions.microsoft_graph : replace(name, ".Read.", ".ReadWrite.") if strcontains(name, ".Read.")
    ])) == 0
    error_message = "The app holds the Read or the ReadWrite form of a permission, never both."
  }
}

run "a_permission_of_your_own" {
  command = plan

  variables {
    areas                   = ["messages"]
    other_graph_permissions = ["Mail.Read"]
  }

  assert {
    condition     = contains(output.permissions.microsoft_graph, "Mail.Read")
    error_message = "other_graph_permissions are asked for too."
  }
}

run "a_permission_that_does_not_exist" {
  command = plan

  variables {
    other_graph_permissions = ["Mail.Raed"]
  }

  expect_failures = [var.other_graph_permissions]
}

run "an_area_that_does_not_exist" {
  command = plan

  variables {
    areas = ["teams"]
  }

  expect_failures = [var.areas]
}

run "writing_in_an_area_that_only_reads" {
  command = plan

  variables {
    areas       = ["entra"]
    write_areas = ["entra"]
  }

  expect_failures = [var.write_areas]
}

run "writing_in_an_area_left_out" {
  command = plan

  variables {
    areas       = ["entra"]
    write_areas = ["pim"]
  }

  expect_failures = [var.write_areas]
}

run "a_domain_for_the_tenant" {
  command = plan

  variables {
    tenant_id = "contoso.onmicrosoft.com"
  }

  expect_failures = [var.tenant_id]
}

# From here on the app exists.
run "made" {
  command = apply

  assert {
    condition     = output.client_id == "22222222-2222-2222-2222-222222222222" && strcontains(output.profile, "client_id = \"${output.client_id}\"") && strcontains(output.profile, "tenant_id = \"${var.tenant_id}\"")
    error_message = "The profile names the app and its tenant."
  }
}

# The client id of an app about to be replaced is not known in a plan, so this fails if it would be.
run "changes_keep_the_app" {
  command = plan

  variables {
    name                    = "Another name"
    areas                   = ["entra", "messages"]
    write_areas             = ["messages"]
    other_graph_permissions = ["Mail.Read"]
  }

  assert {
    condition     = output.client_id == run.made.client_id
    error_message = "Every profile holds the client id, so no change may make a new app."
  }
}

run "another_tenant_needs_a_state_of_its_own" {
  command = plan

  variables {
    tenant_id = "55555555-5555-5555-5555-555555555555"
  }

  expect_failures = [terraform_data.tenant]
}
