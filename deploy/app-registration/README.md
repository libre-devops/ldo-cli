# App registration for signing in with ldo

Terraform that makes the app registration an `interactive` or `device-code` profile signs in as
(see [Signing in](../../docs/authentication.md#your-own-app-registration)), using
[libre-devops/service-principal/azuread](https://registry.terraform.io/modules/libre-devops/service-principal/azuread/latest).
It makes:

- an app for one tenant, a public client with the redirect `http://localhost`, and no secret or
  certificate: `ldo` signs in as you, and the app holds nothing to steal;
- the delegated permissions of the [areas](#areas) you choose, with admin consent for every user.
  Each acts as the person signed in, so the app can do no more than they can.

## Making it

You need Terraform 1.9 or later, the Azure CLI, and to be a Global Administrator, an Application
Administrator or a Cloud Application Administrator, because this gives consent for every user.

1. Get this folder, and sign in to the tenant:

   ```bash
   git clone https://github.com/libre-devops/ldo-cli
   cd ldo-cli/deploy/app-registration
   az login --tenant <tenant id> --allow-no-subscriptions
   ```

2. Make a folder outside the clone, such as `ldo-app-registration` in your home folder, and write
   your choices in a file there, named after the tenant. This is `contoso.tfvars`:

   ```hcl
   tenant_id = "<tenant id>"

   # Leave these out for an app that only reads.
   write_areas = ["messages", "pim"]
   ```

3. Make the app. Terraform lists what it will make, the permissions included, and asks first:

   ```bash
   terraform init -backend-config="path=$HOME/ldo-app-registration/contoso.tfstate"
   terraform apply -var-file="$HOME/ldo-app-registration/contoso.tfvars"
   terraform output -raw profile        # a profile for the config file (ldo config path says where it is)
   ```

4. Check the sign-in, and which of `ldo`'s Microsoft Graph features it covers:

   ```bash
   ldo graph whoami -p me
   ldo entra token graph -p me
   ```

Keep both files. The `.tfstate` is Terraform's only record of the app: without it, the next apply
makes a second one.

## Areas

`areas` says what the app is for, and `write_areas` which of those areas may also change something,
when a command is given `--write`.

| Area | Commands | API | To read | With `write_areas` |
| --- | --- | --- | --- | --- |
| `azure` | `ldo azure`, `ldo logicapp`, `ldo pim --azure` | Azure Resource Manager | `user_impersonation` | |
| `copilot` | `ldo copilot apps` | Microsoft Graph | `AppCatalog.Read.All` | `AppCatalog.ReadWrite.All` |
| `defender` | `ldo xdr incidents`, `detections`, `hunt`, `timeline` and `pivot`, `ldo graph hunt`, `ldo devices av-signature` | Microsoft Graph | `CustomDetection.Read.All`, `SecurityIncident.Read.All`, `ThreatHunting.Read.All` | `CustomDetection.Read.All`, `SecurityIncident.ReadWrite.All`, `ThreatHunting.Read.All` |
| `defender_for_endpoint` | `ldo xdr machines`, `alerts`, `vulns`, `indicators` and `stale`, and `--endpoint` elsewhere | Defender for Endpoint | `AdvancedQuery.Read`, `Alert.Read`, `Machine.Read`, `Vulnerability.Read` | `AdvancedQuery.Read`, `Alert.Read`, `Machine.Read`, `Ti.ReadWrite`, `Vulnerability.Read` |
| `entra` | `ldo entra`, and `ldo graph get-user` and the like | Microsoft Graph | `AuditLog.Read.All`, `Directory.Read.All`, `Policy.Read.All`, `RoleEligibilitySchedule.Read.Directory` | |
| `intune` | `ldo intune`, and `--intune` and `--compliant` elsewhere | Microsoft Graph | `DeviceManagementManagedDevices.Read.All` | |
| `key_vault` | `ldo keyvault` | Key Vault | `user_impersonation` | |
| `log_analytics` | `ldo logs` | Log Analytics | `Data.Read` | |
| `messages` | `ldo news`, `ldo planner` | Microsoft Graph | `ServiceMessage.Read.All`, `Tasks.Read` | `ServiceMessage.Read.All`, `Tasks.ReadWrite` |
| `pim` | `ldo pim`, for Entra roles and groups | Microsoft Graph | `Group.ReadBasic.All`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `RoleManagement.Read.Directory`, `RoleManagementPolicy.Read.AzureADGroup` | `Group.ReadBasic.All`, `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `RoleAssignmentSchedule.ReadWrite.Directory`, `RoleManagement.Read.Directory`, `RoleManagementPolicy.Read.AzureADGroup` |

- **The default is `copilot`, `defender`, `entra`, `intune`, `messages` and `pim`**, and those only
  read.
- **`azure` and `key_vault` are not limited to reading.** Microsoft has one permission for each, and it
  lets the app do whatever the person signed in may do there. `ldo` itself changes nothing without
  `--write`.
- **The Azure CLI's own sign-in covers four areas already:** `azure`, `defender_for_endpoint`,
  `key_vault` and `log_analytics`. Choose them to use one profile for everything. All but `azure` need
  the tenant to know the API, which it does once it has Defender for Endpoint, a vault or a workspace.
  Until then Terraform stops with "No service principal found".
- **Two lists need `write_areas` even to read:** PIM requests (`ldo pim requests` and `approvals`), and
  `ldo xdr indicators`. Microsoft has no permission that only reads either.
- **Some commands use two areas.** `ldo devices check`, `show` and `watch` need `entra` and
  `defender_for_endpoint`, unless given `--no-defender`. Looking somebody up by name, as in
  `ldo pim eligible --user`, needs `entra`. Naming a workspace for `ldo logs`, in place of its id, needs
  `azure`.

## Variables

| Name | Default | What it is |
| --- | --- | --- |
| `tenant_id` | none: required | The tenant's id. The app is made there, whichever tenant the Azure CLI is on |
| `name` | `ldo (delegated sign-in)` | The registration's display name |
| `areas` | `copilot`, `defender`, `entra`, `intune`, `messages`, `pim` | What the app is for |
| `write_areas` | none | The areas whose commands may also change something |
| `other_graph_permissions` | none | More Microsoft Graph delegated permissions, by name, for what you read with `ldo graph get` |

## Changing it later

Edit the `.tfvars` file and run the `terraform init` and `terraform apply` of step 3 again, from a new
clone if the first is gone. The app keeps its client id whatever you change, so nobody's profile does. A
permission you no longer ask for goes from the app and from the consent. `ldo` has the change from its
next command.

- If Terraform asks for `tenant_id`, the `-var-file` is missing, and your other choices with it. Press
  Ctrl+C and add it.
- A plain `terraform init` starts an empty state in this folder, and the next apply makes a second app.
  If that has happened, run `terraform destroy` with the same `-var-file` there, then step 3's
  `terraform init` with `-reconfigure`.
- Each tenant needs a pair of files of its own, and its profile a name other than `me`. Change to
  another tenant's with
  `terraform init -reconfigure -backend-config="path=$HOME/ldo-app-registration/fabrikam.tfstate"`.
  Terraform refuses a state that belongs to a different tenant.

## If you made an app by hand

The commands these docs gave before made an app that could also use Azure, list and activate PIM roles,
and raise Planner tasks. These choices keep all of that:

```hcl
areas       = ["azure", "copilot", "defender", "entra", "intune", "messages", "pim"]
write_areas = ["messages", "pim"]
```

Make this app beside the old one, put its `client_id` in the profile, and check it as in step 4. Then
delete the old app in Entra ID, under App registrations. Both have the same name unless you set `name`,
so go by the client id.

## US Government and China

Not tried there. Point the Azure CLI at the cloud first (`az cloud set --name AzureUSGovernment` or
`AzureChinaCloud`), set `ARM_ENVIRONMENT` to `usgovernment` or `china` before running Terraform, and add
`cloud = "usgov"` or `cloud = "china"` to the profile it prints. Microsoft Graph there may lack one of
the permissions, and the plan then stops: take its area out of `areas`.

## Removing it

After the `terraform init` of step 3, `terraform destroy` with the same `-var-file` removes the app, its
service principal and the admin consent. A profile that still names its `client_id` can no longer sign
in: take the profile out of the config file, or set its `auth` to `azure-cli`.
