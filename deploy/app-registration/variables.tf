variable "tenant_id" {
  description = "The tenant the app is for, by its id. Everything is made there, whichever tenant the Azure CLI has as its current one, so sign in to it first. One state file holds one tenant's app."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", var.tenant_id))
    error_message = "tenant_id must be the tenant's id, a GUID in lower case, and not its domain: az account show --query tenantId prints it."
  }
}

variable "name" {
  description = "Display name of the app registration."
  type        = string
  default     = "ldo (delegated sign-in)"
}

variable "areas" {
  description = "What the app is for: the areas of ldo whose commands it lets you use. One or more of azure, copilot, defender, defender_for_endpoint, entra, intune, key_vault, log_analytics, messages and pim. The default ones only read. azure and key_vault have one permission each, which allows whatever the person signed in may do there. The README says what each area asks for."
  type        = set(string)
  default     = ["copilot", "defender", "entra", "intune", "messages", "pim"]

  validation {
    condition = length(var.areas) > 0 && length(setsubtract(var.areas, [
      "azure", "copilot", "defender", "defender_for_endpoint", "entra", "intune", "key_vault", "log_analytics", "messages", "pim",
    ])) == 0
    error_message = "areas must be one or more of azure, copilot, defender, defender_for_endpoint, entra, intune, key_vault, log_analytics, messages and pim."
  }
}

variable "write_areas" {
  description = "The areas whose commands may also change something, when they are given --write: any of copilot, defender, defender_for_endpoint, messages and pim. Each must be in areas as well. None by default."
  type        = set(string)
  default     = []

  validation {
    condition     = length(setsubtract(var.write_areas, ["copilot", "defender", "defender_for_endpoint", "messages", "pim"])) == 0
    error_message = "write_areas may hold copilot, defender, defender_for_endpoint, messages and pim. Being in areas is enough for the others: entra, intune and log_analytics only read, and azure and key_vault have a single permission each."
  }

  validation {
    condition     = length(setsubtract(var.write_areas, var.areas)) == 0
    error_message = "Each of write_areas must be in areas as well."
  }
}

variable "other_graph_permissions" {
  description = "Microsoft Graph delegated permissions to ask for beyond those of the areas, by name, for what you read with ldo graph get."
  type        = set(string)
  default     = []

  validation {
    condition     = length(setsubtract(var.other_graph_permissions, keys(data.azuread_service_principal.graph.oauth2_permission_scope_ids))) == 0
    error_message = "Microsoft Graph has no delegated permission called ${join(" or ", setsubtract(var.other_graph_permissions, keys(data.azuread_service_principal.graph.oauth2_permission_scope_ids)))}."
  }
}
