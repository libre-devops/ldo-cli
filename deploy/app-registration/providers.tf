# Signs in as whoever the Azure CLI is signed in to this tenant as.
provider "azuread" {
  tenant_id = var.tenant_id
}
