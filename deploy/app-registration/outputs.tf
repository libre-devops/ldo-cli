output "client_id" {
  description = "The registration's Application (client) ID: the profile's client_id."
  value       = module.app_registration.client_ids["app"]
}

output "tenant_id" {
  description = "The tenant the registration is in: the profile's tenant_id."
  value       = var.tenant_id
}

output "permissions" {
  description = "The delegated permissions the app has, by API, with admin consent for every user. The plan shows them by name before anything is made."
  value       = merge({ microsoft_graph = sort(local.chosen_graph) }, { for area, needs in local.chosen_apis : area => needs.scopes })
}

output "profile" {
  description = "A profile that signs in with the app, to paste into the config file."
  value       = <<-TOML
    [microsoft.profiles.me]
    tenant_id = "${var.tenant_id}"
    auth = "interactive"            # or "device-code", where there is no browser
    client_id = "${module.app_registration.client_ids["app"]}"
  TOML
}
