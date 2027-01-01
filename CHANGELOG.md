# Changelog

All notable changes to libre-devops-helpers are recorded here. The project follows
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- `ldo terraform coverage` checks that a Terraform module exposes every argument and block of the
  resources it manages. Each resource in a folder's own `.tf` files is held against the schema of
  its provider, asked of terraform in a folder that is initialised already, or read from a file
  with `--schema`. It finds what is missing, a `timeouts` block a resource could have, a deprecated
  argument still set and one the provider does not have. A gap left on purpose goes in the
  module's `.schema-coverage.yaml` with its reason, and an entry that hides no gap is found too,
  with why. It does what the `schema_coverage.py` script in each Libre DevOps module did, finding
  the same problems with the same last line, needs no `python-hcl2` or `pyyaml`, and exits 3 when
  it finds anything.
- `libre_devops_helpers.terraform.coverage`, for a library caller: a provider schema read from a
  file or from terraform, a resource held against it (`gaps`), and a module checked (`check`).

- `ldo gcp whoami` shows the Google account that gcloud is signed in as and the project it reads,
  with the project's number, parent and state. `ldo gcp projects` lists every project the account
  can read, with its labels. They sign in as gcloud does, for the configuration `-p` names, and
  there is no key file anywhere: in a pipeline the token comes from workload identity federation,
  through gcloud or in `GOOGLE_OAUTH_ACCESS_TOKEN`.
  In GitHub Actions both ask the runner to hide each project's number, and the number of its
  organisation or folder, in the job's log (`::add-mask::`), before they print them.
- `libre_devops_helpers.gcp`, for a library caller: a Google access token from gcloud or the
  environment, gcloud's configurations and projects, and a client base for Google's APIs.
- `ldo aws roles` lists an account's IAM roles and who each trusts, read from its trust policy,
  with `--path` for the roles under one path. `ldo aws oidc` shows who may sign in through the
  account's OIDC providers: each role that trusts one, with the subjects and audiences it takes.
  It warns of a role that names no subject, which takes every identity the provider signs in, and
  shows a provider no role trusts and a role left trusting a provider the account has not got.
  Both only read.
- `ldo aws regions` lists the regions the account may use, and with `--all` those it has not
  turned on. `ldo aws resources` lists the tagged resources in a region, or with `--all-regions`
  in every region the account may use, narrowed by `--type` (`s3`, `ec2:instance`) and `--tag`
  (`KEY=VALUE`, or `KEY`). It is what AWS's tagging API knows: a resource is there once it has
  been tagged, as everything Terraform deploys with default tags is.
- `ldo aws whoami` shows the AWS account and identity that the AWS CLI is signed in as: the account,
  the partition, whether it is a user, a role session or the root user, and its ARN. It signs in as
  the AWS CLI does, with the profile `-p` names, so `aws login`, IAM Identity Center and assumed roles
  all work, and `ldo` keeps no sign-in of its own. Without the AWS CLI it uses `AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY`, as a pipeline sets them. Signed in as the root user, it warns.
- `libre_devops_helpers.aws`, for a library caller: credentials from the AWS CLI or the environment,
  request signing (Signature Version 4) with nothing but the standard library, and a client base for
  AWS's APIs. There is still no runtime dependency beyond `requests` and `typer`.

### Changed

- `libre_devops_helpers.terraform.policy.reader` is now `libre_devops_helpers.terraform.reader`,
  since the coverage check reads a module's files with it too. `terraform.policy` still gives
  `read` and `UnreadableError`.

## 0.24.0

### Security

- On Windows, `ldo` ran a program called `az` from the current folder in place of the Azure CLI, so any
  command run in a folder with an `az.cmd` of somebody else's in it ran that. So it was for `terraform`,
  `terraform-docs`, `tfpolicy` and `powershell`. A program is now taken only from the folders that `PATH`
  gives in full, on every system.

### Added

- `password_command`, `client_secret_command` and `token_command`: a profile can give the command that
  prints its secret. So 1Password, Bitwarden, KeePassXC, `pass`, Azure Key Vault or a script of your own
  can keep it, on Linux, macOS and Windows, and in WSL it can be one that Windows keeps. Only your own
  config file can give one, no shell reads it, and what it prints is never shown or logged.
- `ldo secret list` shows these too, with the program each would run. In its JSON `command` is new, and
  `name` and `saved` are null for one.

### Fixed

- A kept ServiceNow sign-in is no longer forgotten when there is no client secret to use it with, as in a
  scheduled run without the variable.
- `ldo snow sign-out` and `ldo entra sign-out` no longer read a profile's secrets.

## 0.23.0

### Added

- `ldo secret set`, `get`, `list` and `delete` keep a password, an API token or a client secret in
  Windows Credential Manager, the macOS keychain or the Linux keyring. A profile names it with
  `password_keychain`, `client_secret_keychain` or `token_keychain`. The environment variable still wins
  when it is set, so pipelines need no change. Windows and macOS need nothing installed; Linux needs
  `secret-tool`. `ldo-go` and LibreDevOpsHelpers read the same entries.

### Fixed

- With `token_cache = "keychain"` on Windows, a sign-in that Windows refuses to encrypt, as it can in an
  SSH session, is an error that says so. It was a traceback.
- A kept sign-in that cannot be used, such as one in a locked keychain, says what to do about it. It costs
  one sign-in however many APIs the command calls, and `ldo snow sign-in` no longer says it was kept.

## 0.22.0

### Added

- `deploy/app-registration`: Terraform for the app registration `ldo` signs in as, in place of the
  Azure CLI commands the docs gave. The app holds the delegated permissions of the areas you choose.
  The default ones only read; an area in `write_areas` can also change something, with `--write`.
  An app made with the old commands keeps working. It lacks the permissions `ldo xdr detections`,
  `ldo intune` and parts of `ldo entra` need, which the new one has by default. The old one could also
  use Azure, list and activate PIM roles and raise Planner tasks, which the new one does only when
  asked to: its README says how to keep all of that.

### Changed

- `ldo entra token graph` also says whether the token covers the Message Center, Planner, and the names
  of Entra roles and groups that `ldo pim` shows.
- When Graph refuses an `ldo pim` command, the hint names `write_areas = ["pim"]`, which listing
  requests and activating a role need.
- The default image has the Azure CLI 2.94.1.

### Fixed

- `ldo azure policy eval` and `test` check each item of a list parameter against its allowed values, as
  Azure does. They compared the list as a whole, and refused 48 of Microsoft's built-in definitions with
  their own defaults. An empty list of allowed values, which one more has, limits nothing.

## 0.21.1

### Fixed

- `ldo xdr detections export` writes a rule's `lookback`, `event_grouping_kind`, `incident` and
  `log_analytics_workspace_ids`, where they are not what Defender does by itself. They were left out
  of the file, and `terraform-msgraph-xdr-custom-detection-rules` sets back what a file does not
  give.
- An exclusion may name the entity kinds `ai_agents`, `registry_keys` and `teams_messages`, which the
  Terraform module now maps.
- On a full disk, a command whose output goes to a file says `cannot write the output: No space
  left on device`, and one with a page that cannot be written says why. With stdout closed
  (`>&-`), a command that writes a table or a page runs to its end. All three ended with a
  traceback.

## 0.21.0

### Added

- `ldo terraform policy`: checks Terraform policies (files ending `.policy.hcl`) and their tests
  (`.policytest.hcl`) offline. `lint` finds what the Libre DevOps standard asks for and tfpolicy
  accepts a policy without, such as a policy that does nothing or a file whose name keeps it from
  being read. `validate` and `test` run tfpolicy on every folder that holds policies, and `test`
  then finds each condition and filter that could go wrong without a test failing. `fmt` gives
  the files the layout of `terraform fmt`, which passes over them, and with `--check` only says
  which would change. `check` runs them all, changes nothing, and puts every finding in one list.
  Anything found is exit code 3, so a pipeline can gate on it. `lint` needs no tool; the others
  need tfpolicy, terraform (or OpenTofu's `tofu`) or both on `PATH`. See docs/terraform.md.

### Fixed

- A file name that is not UTF-8 is written as it is, in a table, CSV, TSV or a page. It ended the
  command with a traceback.

## 0.20.0

### Changed

- The Defender table `DisruptionAndResponseEvents` has the columns Microsoft's reference now
  lists, read again on 2026-12-22: `DataSource` in place of `DataSources`, and `AlertId`,
  `ActionReason`, `FailureReason`, `AccountObjectId`, `ApplicationId`, `ApplicationObjectId` and
  `ServicePrincipalObjectId`. A rule, a hunt or a test that names `DataSources` is refused now, as
  Defender refuses it. No other table changed.

### Fixed

- An Azure role deactivated in the last few minutes is said to be that. Azure goes on listing it as
  assigned with no end, and will not activate it again until it stops, so `ldo pim activate` called
  it active already and `ldo pim deactivate` said it was assigned outright.
- A key vault whose firewall refuses this machine is said to be that. The hint named a missing
  permission.
- Key Vault's own words for a refusal are shown, with the address its firewall refused. Only the
  code was.
- An Entra or group role that PIM refuses to activate or deactivate says why (MFA, too soon, the
  wrong ticket). A general hint about scopes took its place.
- A ServiceNow instance written with a username or password in its address is refused.
- A profile with an app of its own, used for an API that app has no permission for, says so and
  keeps the sign-in. It said the refresh token was refused, forgot the sign-in and asked for a
  new one, which is refused the same way.
- `ldo snow sir raise` refuses a short description or a name that starts `javascript:`, which an
  instance runs as a script when it is looked for, and an empty name (`-s assigned_to=`), which
  found whoever has no email. A table a field points into that is not there no longer brings the
  hint that Security Incident Response is not installed.
- `ldo pim deactivate` takes a request that comes back `Revoked` as done, which is how PIM says
  that a role was given back. It called it a failure, and left the roles after it alone.
- `ldo pim requests` for Azure, and `ldo pim activate` with `--scope`, work on a real tenant.
  Azure refused the way they asked for your requests (`InsufficientPermissions`), whatever your
  role. `pim requests` now lists the requests for your roles, whoever made them, as it does for
  Entra roles and groups.
- `ldo copilot validate` no longer crashes on a damaged, encrypted or oddly packed zip, a manifest
  over 64 MB, an address such as `https://[example`, or JSON nested thousands deep: each is an
  error or a finding, and `copilot apps publish` refuses such a package. An app manifest, agent
  or plugin that is JSON but not an object fails, where it passed, and so does an empty
  `PackageManifest.yaml`. A finding's place counts every item of its list. A zip that unpacks to
  more than 256 MB is refused, and so is a link to a file that has gone.
- `ldo copilot validate` fails a plugin, language or connector file named by an address that cannot
  be one, and no longer says that a store manifest too big to read is not at the root.
- `ldo copilot apps publish` reads the package once, so the bytes checked are the bytes sent, and
  refuses one over 64 MB.
- `ldo copilot test` and `xdr detections test` make no tables when there are none to make, and a
  `--tables` file whose column type is not text is an error, where it crashed.
- JSON nested thousands deep is an error in the `json` commands, and no longer a crash.

## 0.19.0

### Fixed

- `ldo logicapp eval` no longer stops when an expression reads `actions()`, `body()` or
  `outputs()` of an action in a branch the run did not take. Every action in an If's other
  branch, in a Switch's cases not chosen (and its default, when a case was), and inside an
  action that was itself Skipped, is now Skipped, as Azure's run history shows it, so it
  reads as any Skipped action does: `actions('X')?['status']` is `Skipped`, and `body('X')`
  stops, since a Skipped action gave no outputs. A failure exit that reads how every step
  ended can now be run offline.

## 0.18.0

### Added

- `ldo snow sir`: ServiceNow security incidents (Security Incident Response). `list` shows
  them, newest first, open ones unless `--all`, with `--mine` and an encoded `--query`.
  `fields` lists every field a security incident has as the instance defines it (its type,
  the table that adds it, what a reference points into, whether it can be set, its default
  and its choices), and `choices` lists the values and labels of one field or all of them.
  `raise` raises one: the short description as its argument, `-d` for the description, and
  any other field with `--set FIELD=VALUE`, a choice by its value or label, a reference by
  its sys_id or name (a person by name, user ID or email too), a list with commas between.
  Everything is checked against the instance before anything is sent, including that an
  `assigned_to` is in the `assignment_group`. It sends nothing without `--write` (a dry run
  exits 3), makes the security incident once, never again after a timeout, and leaves alone
  an open one with the same short description, naming it, so a second run raises nothing.
  `snow whoami` now says whether your roles cover reading and raising security incidents.
  See docs/servicenow.md, and docs/servicenow-sir-fields.md for every field and its choices.
- ServiceNow sign-in with single sign-on and no application registry entry of your own:
  `sign_in = "sdk"` signs in in a browser through the ServiceNow SDK application the
  instance comes with, then takes the code its page shows, hidden. It needs the
  `sdk_support_admin` role. `public_client = true` signs in through an entry of your own
  that is a public client, with no secret. See docs/servicenow.md.
- For the library: `servicenow.security_incidents` (`SecurityIncidentClient`, `Field`,
  `Choice`, `SecurityIncident`, `Asked`, `read`, `carry_out`, `resolve`),
  `TableClient.insert`, and `OAuthApp.sdk` with `OAuthApp(public=..., scope=...)`.

### Changed

- A ServiceNow error now says why, as the instance does in its `detail` (an access control,
  or the business rule that refused a change), where it said only "Operation Failed". A
  refusal by a business rule gets its own hint, not the one for a missing role.

## 0.17.0

### Added

- `ldo copilot validate`: checks Copilot agents offline. A Microsoft 365 Copilot app
  package (a folder or a zip) is checked against Microsoft's JSON schemas for the versions it
  declares (app manifest 1.19 to 1.31, declarative agent 1.6 to 1.9, API plugin 2.1 to 2.4,
  all shipped in the package) and the rules the schemas leave out: icon sizes, the files it
  names, versions, the package's layout and size. Skills (`SKILL.md`), Security Copilot
  manifests (against the rules in Microsoft's manifest reference, which has no published
  schema) and Security Store packages are checked too, and a folder is searched for all of
  them. `--store` adds Marketplace policy 1140.9 and the Security Store's review. Each
  finding is a FAIL, WARN or INFO with its file and JSON path; exits 3 on a FAIL. See
  docs/copilot.md.
- `ldo copilot test`: runs the KQL in `.kql` files and Security Copilot KQL skills in the
  Kusto emulator, in the hunt test format plus two keys: `inputs`, values for the query's
  `{{Name}}` placeholders (a skill input's `DefaultValue` fills one a case leaves out), and
  `output`, rows the result must hold, each matched by a result row of its own on the
  columns it gives, in any order. A query runs on Defender's tables or a Sentinel
  workspace's, by a skill's `Target`, or for a file by `--target`, its name
  (`alerts.sentinel.kql`) or the tables it names; `--tables` adds your own.
- `ldo copilot apps list` and `show`: the organisation's own apps in the Teams app catalog,
  with each version's state. `ldo copilot apps publish ZIP`: publishes an app package, or
  with `--update` a new version, or with `--review` submits it for review. It checks the
  package as `validate` does first, reads the catalog and leaves alone what is there
  already, and sends nothing without `--write` (a dry run exits 3). Delegated only; see
  docs/permissions.md for what it needs.
- Microsoft Sentinel's table schemas beside Defender's: 35 tables as a Log Analytics
  workspace has them, Defender XDR's Device, Email, Alert and Identity tables among them, as
  Azure Monitor's reference lists them (read 2026-12-20). `--tables` files may also be
  written `{"MyTable": [{"name": ..., "type": ...}]}`.
- JSON Schema checks (`ldo json check --schema`, `ldo yaml check --schema`) now apply
  `propertyNames` and `dependencies`, and read `\p{L}` and the other Unicode categories in a
  `pattern`.
- For the library: `microsoft.copilot` (`validation`, `kql_tests`, `catalog`,
  `publishing`), `microsoft.detections.expected_rows` and `values`,
  `detections.tables.sentinel_tables`, `testing.read_tests`, and `ApiClient.request(...,
  content=bytes)` for a raw request body such as a zip.

### Changed

- `xdr detections test` and `xdr hunts test` work as before; the emulator's result now
  carries each column's Kusto type, and the value typing they share lives in
  `microsoft.detections.values`.

## 0.16.0

### Added

- `ldo pim activate` and `ldo pim deactivate`: activate a role you are eligible for through
  PIM, and end one you activated before its time is up. An Entra role is named by its name,
  an Azure role by its name with `--scope`, a group with `--group` (and `--owner` for its
  ownership), and one run takes several. They act for whoever is signed in and nobody else,
  and send nothing without `--write`: a dry run says what would be asked for and exits 3.
  How each role stands, and what its settings ask, is read before anything is sent. A role
  active already is left alone, and so is one whose request is waiting for approval; a role
  you are not eligible for, a duration longer than the role allows (`--for`, by default the
  longest), or no `--ticket` for a role that wants one stops the run with nothing sent.
  `--reason` is always needed to activate. A role that needs approval is asked for and then
  shows `waiting for approval`, with exit 3. `deactivate` leaves alone a role assigned
  outright and one activated less than five minutes ago, which Microsoft refuses. One run
  sends 20 requests at most (`--max-changes`), and each request is sent once, never again
  after a timeout. Microsoft checks MFA and any Conditional Access authentication context
  itself: a request refused for want of one is explained, not answered. No new permissions:
  the scopes the reading `pim` commands need cover it, and Azure roles work with the Azure
  CLI's sign-in. Microsoft's reference shows the request that deactivates a role by name
  only, so that request is the least proven part. See docs/pim.md.
- For the library: `microsoft.pim.changes` (`Asked`, `plan`, `carry_out`), `Standing`, the
  PIM clients' `role_standings`, `group_standings`, `standings` and `change`, and
  `DecodedToken.object_id`.

### Changed

- The note after `ldo pim approvals` says that `ldo` does not approve requests, where it said
  that `ldo` only reads.
- `SECURITY.md` and `CONTRIBUTING.md` no longer describe `ldo` as read-only, and the security
  policy now covers the commands that write: one changing anything without `--write`, or
  more than `--max-changes` in one run, is in scope.

## 0.15.0

### Added

- `ldo xdr pivot KIND INDICATOR...`: where an address, a file's hash or a user has been seen.
  One Advanced Hunting query looks for the indicators in every table with a column for that
  kind (`ip`, `hash` or `user`), chosen by name from the tables the package ships, and lists
  each table and column they were seen in, with how many events and the first and last. It
  takes several indicators, stdin or a file (up to 1000), so a list is swept with one query.
  An IPv4 address is also looked for as IPv6 writes it. A table or column the tenant does
  not have is skipped and named, so "not seen" is never said of somewhere that was not
  searched. The default window is the last 7 days; `--table` narrows it, `--endpoint` searches
  the device tables with the Azure CLI's sign-in, and `--show-query` prints the KQL. See
  docs/defender.md.
- `ldo xdr incidents assign`, `status`, `classify`, `close`, `comment` and `tag`: triage
  from the command line. Each takes several incidents (arguments, stdin or a file), reads
  them, and says what it would change about each; nothing is changed without `--write`,
  and without it the command exits 3 when there is something to change. An incident already
  as asked is left alone, so a command run twice changes nothing the second time. `assign`
  gives an owner (`--to`, `--me` or `--nobody`); `status` sets active or in progress;
  `classify` records a classification with its determination, as the portal pairs them;
  `close` resolves with both and a reason; `comment` adds a comment once; `tag` adds and
  removes the tags people give. One run changes 20 incidents at most unless `--max-changes`
  raises it, a failure stops the run and says how far it got, and an incident merged into
  another is left alone. They need `SecurityIncident.ReadWrite.All` and a role such as
  Security Operator, so a profile with your own app registration. See docs/defender.md.
- `IncidentsClient.change` and `microsoft.incidents.changes` (`Asked`, `plan`, `carry_out`)
  for the same from Python: a plan holds only what differs, and only a plan is sent.
- `ldo jira assign`, `transition`, `label` and `comment`: change Jira issues from the command
  line, by the same rules as the incident commands. Each takes several issues (arguments,
  stdin or a file), reads them, and says what it would change about each; nothing is changed
  without `--write`, and without it the command exits 3 when there is something to change.
  An issue already as asked is left alone, every issue is read before any is changed, one
  run changes 20 at most unless `--max-changes` raises it, and a failure stops the run and
  says how far it got. `assign` gives issues to someone found by name or email among those
  the project can give issues to (`--to`), to you (`--me`) or to nobody (`--nobody`);
  `transition` moves them to a status by the transition their workflow has for it, with
  `--via` to choose between several, and refuses one whose screen needs a field; `label`
  adds and removes labels; `comment` adds plain text once. They need nothing past the API
  token and the project's own permission for the change. See docs/atlassian.md.
- `JiraClient.change` and `atlassian.jira.changes` (`Asked`, `read`, `plan`, `carry_out`)
  for the same from Python, with `JiraClient.comments`, `transitions`, `assignable` and
  `me`, and `atlassian.adf` to write and read Atlassian's document format as plain text.
- `core.changes`: the rules every change shares (the limit, what became of each plan), for
  a library caller planning changes of their own.

### Changed

- `ldo` no longer calls itself read-only, in its help, its PyPI summary or its image's
  description: it reads unless a command is given `--write`. The commands that can change
  a tenant or a site are listed in docs/permissions.md.
- A Jira error that names a field (`assignee: ...`) now shows it; before, only Jira's
  general messages were shown, and an error with none read as its HTTP status alone.

### Fixed

- A request that would do a thing twice if it were sent twice is no longer sent again after
  a timeout, a dropped connection or a 5xx, when it may have been taken: only after a 429,
  which says it was not. This is the comment `ldo xdr incidents comment --write` adds, and
  the task `ldo planner add-news --write` and `add-rollup --write` raise, which could
  otherwise have been made twice. Every other request is retried as before.
- `ldo xdr timeline --since 30d` no longer warns that the window is past the 30 days
  Advanced Hunting keeps: a window of exactly that long was worked out a moment before it
  was checked, and so was always a moment too old.

## 0.14.0

### Added

- `ldo azure policy`: Azure Policy offline. `aliases TYPE... --save FILE` fetches the aliases of
  resource types (each alias's path for the latest API version, and whether each type takes
  tags and a location) into a file. `eval DEFINITION RESOURCE` says what a definition does to
  each resource: the effect Azure applies, `compliant`, `not_applicable`, `Disabled`, or
  `failed` when a function fails, from the definition as the portal exports it, its properties
  or its rule, in JSON or YAML. It follows the modes, Microsoft's applicability rules, every
  operator, `[*]` aliases, field and value counts, the template functions a rule may call and
  the policy's own; with `--explain`, each condition with its value, result and place in the
  file, and the resource as `Modify` or `Append` would leave it; and with `--related`, the
  resources an `IfNotExists` effect looks for. `test DEFINITIONS --tests FOLDER` runs each
  definition's cases from a YAML file of its name. Both exit 3 when the definition would act,
  or a case fails. See docs/azure-policy.md.

### Changed

- The Defender tables that `ldo xdr detections test` and `check --action-types` know are the
  ones Microsoft's advanced hunting reference lists: all 66 (there were 41), each with the
  columns and types its page gives. They were taken from Microsoft's schemas for the copy of
  each table that a Sentinel workspace keeps, which is not Defender's own, so a rule or a test
  the old tables let through may be refused now:
  - Columns only a workspace has are gone: `MachineGroup` on every Device table but
    `DeviceInfo`, the `Av...` columns of `DeviceTvmInfoGathering` (they are in its
    `AdditionalFields`), and Sentinel's own columns of `IdentityInfo`, `AccountSID` among
    them. Columns the reference lists are there: `AlertEvidence.Severity`, for one.
  - JSON that Defender holds as text is a `string` column: `AdditionalFields` in the Device
    tables, `AlertEvidence` and `EmailEvents`, and `DeviceInfo.LoggedOnUsers` and
    `DeviceNetworkInfo.IPAddresses` with it. A rule reads it with `parse_json`, and a test
    gives it as text, `AdditionalFields: '{"GroupName": "Administrators"}'`: a row that
    gives a mapping there is refused, with that said.
  - Other types follow the reference: `EmailEvents.IsFirstContact` is an `int`, and `Port`
    and `DestinationPort` in the identity tables are `int`.
  - `AIAgentsInfo` is `AgentsInfo`, as Microsoft has renamed it.
  - A column that Microsoft's reference for the workspace's copy spells another way is there
    in both spellings (`Isp` and `ISP` in `CloudAppEvents` and `IdentityLogonEvents`, and nine
    more), since only a tenant can say which Defender has.

  `--tables` still puts a table of your own in place of one shipped. `just defender-tables
  --read` takes the reference as it is now. See docs/defender.md.
- `ldo xdr detections check --action-types` knows six more tables have an `ActionType` column
  (`CloudDnsEvents`, `CloudPolicyEnforcementEvents`, `DataSecurityBehaviors`,
  `DataSecurityEvents`, `DisruptionAndResponseEvents` and `IdentityEvents`): a query that
  reads one is checked only when the lists given name that table too.

## 0.13.1

### Fixed

- `ldo xdr detections check --action-types` no longer reports an empty value as an unknown
  action type: `ActionType != ""` asks whether there is one. A character written by its code
  in a compared string (`\u0043`, `\x43`) is read as Kusto reads it.
- A value an exclusion leaves out is lowered as Kusto's `tolower` lowers it, which is what
  the appended line compares it with: the dotted capital I (U+0130) is kept, and a capital
  sigma at a word's end is the same small sigma as anywhere else. Lowered as Python does, a
  value with either never matched.
- `ldo xdr detections test --exclusions`: when a rule's query runs alone but not with the
  line its exclusions append (it no longer returns a column one compares, say), the failure
  says so and shows the line, where it had pointed at a line of the rule's file past its
  query.
- `ldo xdr detections check --exclusions`: a name that is one rule's id and another's file
  name is judged by both, as it is applied to both, and not by the first alone; and a second
  YAML document in an exclusions file is an error, where it had been ignored: Terraform
  refuses the file. An unquoted `yes`, `no`, `on` or `off` (or `y`, `n`) among an
  exclusion's `values`, `rules` or `columns` is an error too: Terraform reads it as true or
  false, so the module was leaving out `true` where `ldo` tested `yes`, and now refuses it.

## 0.13.0

### Added

- `ldo xdr detections check --action-types FILE` checks each `ActionType` value a rule or
  hunt compares (`==`, `=~`, `in`, `startswith` and the like) against Defender's list for
  the tables it reads, with the nearest listed value when it is not there: a rule comparing
  a value Defender never writes can never fire, and its tests pass regardless. It reads the
  list XDRInternals publishes, and any file of the same shape adds to it. Rules on a
  schedule and hunts are checked too, not only continuous rules.
- Exclusions: values a custom detection rule should not alert on (an account, a host, any of
  its entity mapping groups), kept in YAML files apart from the rule, each with the rules it
  applies to, a reason, an expiry date and optionally a ticket. `ldo xdr detections test
  --exclusions PATH` runs each rule with those in force appended to its query, as
  terraform-msgraph-xdr-custom-detection-rules 4.1.0 deploys it, so a test shows whether an
  exclusion hides an alert it should not; `ldo xdr detections check --exclusions PATH`
  reports one past its date or near it, a rule named that does not exist or maps nothing of
  its kind, and each mistake in the files, at its line and column.

## 0.12.0

### Added

- `ldo xdr hunts test` tests hunting queries kept as YAML files offline, in the Kusto
  emulator, as `ldo xdr detections test` does rules: each hunt's `query` runs against the
  rows its test file gives, case by case. A case expects `rows` or `no_rows`, optionally
  with a `count` and the `columns` the result must have; and since a hunt may summarise, its
  result need not have the columns Defender needs to raise an alert. Its JSON names each
  record's `hunt`.

## 0.11.0

### Added

- `ldo xdr detections test` tests custom detection rules offline, in Microsoft's Kusto
  emulator on your own machine: each rule (in the layout of
  terraform-msgraph-xdr-custom-detection-rules) runs against the rows its test file gives,
  case by case, and passes when it alerts, or stays quiet, as the case says, with the
  columns Defender needs and those the rule maps in its result. Problems in a test file are
  reported with their line and column, and a rule with no tests fails. Defender's 41
  advanced hunting tables ship with ldo, from the schemas Microsoft publishes for testing
  Sentinel's KQL; `--tables` adds your own.
- `ldo xdr detections check` checks each continuous (NRT, `frequency: PT0S`) rule offline
  against the limits Defender runs a rule continuously within: one table from Microsoft's
  list, only the operators and functions of Azure Monitor's transformations (with what to
  write instead of `has_any`, `has_all`, `in~` or `between`), no comments, regular
  expressions as quoted strings, and not `EmailEvents`' latest delivery columns. Each
  problem is placed at its line and column in the rule's file, and it exits 3 on one. It
  needs neither a tenant nor the emulator.
- A rule's query that the emulator refuses is one failure for the rule, at its line and
  column in the rule's file (`rules/endpoint/x.yaml:14:5: the query failed: SYN0002: Query
  operator expected.`), with the column or table meant for a misspelt name, and its cases do
  not run. Each query runs once on empty tables before its cases to find this.

### Changed

- An error from Kusto or Log Analytics now gives its specific reason (such as
  `SEM0100: 'where' operator: Failed to resolve column ...`, and a syntax error's line and
  position) rather than "Request is invalid and cannot be executed".

## 0.10.0

### Added

- `ldo logicapp check --schema` checks each definition against Logic Apps' own JSON Schema
  of the workflow definition language too, corrected for what the runtime takes, with each
  problem at its line and column in the file, in every shape (code view, ARM resource, bare
  definition, Terraform template). `--schema wdl` on `ldo json check` and `ldo yaml check`
  does the same for a bare definition, and `ldo logicapp schema` writes the corrected
  schema for an editor; it is published in the repository too, to point an editor at. The
  corrections: values in lower case too, expressions where a number or true or false goes,
  managed identity sign-in, the `JavaScriptCode` action, and the actions inside loops,
  conditions, switches and scopes checked, which the schema pointed at the wrong place. It
  is Microsoft's schema, which Microsoft publishes under the MIT licence, and carries
  Microsoft's notice. See [Logic Apps' own schema](docs/logic-apps.md#logic-apps-own-schema).
- `ldo logicapp check` reads every expression in a definition's triggers, actions and
  outputs as Azure does when the workflow is saved, and places at its line and column one
  it cannot read (`expression-syntax`), a function the language does not have, naming the
  one meant (`expression-unknown-function`: `concatt()`, did you mean `concat()`?), and a
  deprecated function (`expression-deprecated`, a warning). It knows all 137 functions of
  Microsoft's reference, in any case. See [Expressions](docs/logic-apps.md#expressions).
- `ldo logicapp check` reads every action, however deeply nested, for four more things,
  each found by a real defect and placed at its line and column: a `runAfter` naming an
  action at another level, or itself (`runafter-not-sibling`, which Azure rejects at
  deploy); a Filter array, Select, Foreach, If, Switch or Until missing what its type needs
  (`action-shape`); a variable written inside a Foreach that runs in parallel, where a write
  can be lost (`variable-write-in-parallel-loop`, a warning); and `item()` where nothing
  binds it, or `items('X')` with no Foreach X around it (`item-outside-iteration`). See
  [Actions](docs/logic-apps.md#actions).
- `ldo logicapp eval` runs a definition offline and shows what each action was given and
  produced, step by step: calls out are mocked (`--mock NAME=FILE`, a result or a list of
  them, which can say the call Failed), the control, data and variable actions run, and
  expressions are evaluated as strictly as the engine does, exiting 3 on the first one a
  real run would fail on, naming the action. `utcNow()` is `--now`, so a run gives the same
  output every time. See [Running a definition offline](docs/logic-apps.md#running-a-definition-offline)
  and the [Logic App validation notes](docs/logic-app-validation-notes.md).
- `core.json_patch` applies a JSON Patch (RFC 6902), `core.json_text.Places` finds where each
  key and value of valid JSON is, `core.util.closest` names the name meant,
  `microsoft.logicapps.expressions` reads Workflow Definition Language expressions,
  `microsoft.logicapps.evaluation` works out what they give, `simulate` runs a definition
  with mocked results, and `action_checks` finds what is wrong with its actions.
  `ActionNode` carries the collection it is declared in, the actions it sits inside and the
  keys leading to it.

### Changed

- Where a value may take one of several forms (`anyOf`, `oneOf`), a JSON Schema check picks
  the form whose fixed keys (a `const` or an `enum`, such as `type: Http`) the value's own
  keys match before the one with fewest problems, so a Logic App action's problems are
  those of its own type. When every form fixes a key to other values, the message names that
  key and the values allowed, with the one meant (`type: Htpp is not one of Compose, Http or
  Wait: did you mean Http?`).
- A value not in an `enum` names a value listed in several cases (`None`, `none`) once.
- A schema's `additionalItems` beside an `items` that is not a list, where it does nothing,
  is passed over rather than refused, and a refused keyword is named where it is written,
  not at the `$ref` that led to it.
- `ldo logicapp check` has LINE and COLUMN columns, and `line` and `column` in `-o json`
  (null for a finding about the whole definition).
- The PyPI summary and the image's description name Jira and Confluence too.

## 0.9.0

### Added

- `ldo json get` takes values out of JSON by path (`alert.severity`, `items[0]`, `items[-1]`,
  `items[].name`, `["@odata.context"]`): text comes out as it is, so
  `ldo json get rule.json query | ldo xdr hunt` runs the query a file holds. A folder gives a
  table of each file's value.
- `ldo json check` lists what stops files being JSON, and what readers lose or refuse of
  valid JSON (a key given twice, keys differing only in case, a byte order mark), with each
  one's line and column, and exits 3 so a build can gate on it.
- `--repair` on `ldo json show` and `get` fixes comments, trailing commas, single quotes,
  unquoted keys, Python's `True`, `False` and `None`, `NaN` and `Infinity` (as null), and
  documents run together, noting each fix; `--expand` unpacks JSON held in a string.
- `ldo json merge` lays JSON files over a base, deeply (objects key by key, a list replaced,
  appended, de-duplicated or merged `--lists by-key=name`) or as an RFC 7396 merge patch
  (`--patch`, where null deletes). `--strict` refuses a key nothing before had, such as a
  misspelt one, and `--changes` lists what each file changed. Its rules are a shared set of
  cases, for LibreDevOpsHelpers to merge alike.
- `ldo yaml show` shows YAML tidy, or as JSON with `--json`, as a reader gets it: anchors and
  `<<` merges filled in, and values typed as YAML 1.2 types them, so `yes`, `on`, `12:30` and
  `2026-09-24` stay text. `ldo yaml get` takes values out of it by the same paths as
  `ldo json get`, and a folder gives a table of every `.yaml` and `.yml` file. A custom tag
  (`!Ref`, `!reference`) is refused with its line and column, rather than guessed at. Its
  rules are a shared set of cases, for LibreDevOpsHelpers to read alike.
- `ldo yaml check` lists what stops YAML files being read, and where readers disagree on
  what they hold, with each place's line and column, and exits 3 so a build can gate on it.
  It names what Terraform's `yamldecode` does, since it reads YAML neither as 1.2 nor as 1.1
  does: `yes`, `no`, `on`, `off`, `y` and `n` are booleans to it (keys too, so the keys `on`
  and `yes` are one key), a date is rewritten as `2026-09-24T00:00:00Z`, and `.nan` is
  refused. It flags numbers YAML 1.1 reads differently (`010` is 8 there) too.
- `--schema FILE` on `ldo yaml check` and `ldo json check` checks each document against a
  JSON Schema too, with nothing to install, placing each problem at its line and column: a key the schema does not
  have names the key meant (`statuss: not a key here: did you mean status?`), a value not
  allowed names the nearest choice, and `anyOf` and `oneOf` say what is wrong with the form
  that fits best, or which keys are needed. A key marked `deprecated` is a warning. A schema
  using what it cannot check, such as a `$ref` to a URL, is refused, naming it. Its rules are
  a shared set of cases, for LibreDevOpsHelpers to check alike.
- The library's `core.json_text` (read, repair, check, expand), `core.field_paths`,
  `core.json_merge`, `core.yaml_reader`, a YAML 1.2 reader on the standard library alone,
  `core.yaml_check`, and `core.json_schema`, a JSON Schema checker on it too.

### Security

- The default image has the Azure CLI 2.94.0, with oauthlib 4.0.1 and semver 3.2.1, which
  fix the advisories against the versions before, and no longer installs setuptools. The
  Azure CLI now pins msal 1.39.0 itself, so the override that forced it and cryptography 50
  is gone. Its other dependencies are at their newest too, cryptography 50.0.2 among them.

### Changed

- The repository is now [libre-devops/ldo-cli](https://github.com/libre-devops/ldo-cli) (the
  old address redirects), and the images are published as `ghcr.io/libre-devops/ldo-cli`.
  `ghcr.io/libre-devops/python-helpers` stays at 0.8.1.
- The images are built on Python 3.15 (`python:3.15-slim`), and `ldo` is tested on 3.15 too.
- `ldo json` is now a group: what it did is `ldo json show`.
- JSON that is not JSON says whether `--repair` would fix it. `NaN` and `Infinity` are
  refused rather than passed on, as `ldo json` wrote them, which no JSON reader takes.
- Documents written back to back, pretty-printed, are read as several, as jq reads them.

### Fixed

- A key given twice is warned of, with where both are, rather than one value lost silently.
- YAML written by `ldo` (`json show --yaml`, `detections export`) gives a float that is not a
  number as `.nan`, `.inf` or `-.inf`, which YAML reads as a float, rather than `NaN`, a string.

## 0.8.1

### Changed

- The Message Center and Planner page shows how to register the app their delegated Graph
  scopes need (`ServiceMessage.Read.All`, `Tasks.ReadWrite`), and the profile to sign in with.

### Fixed

- GitLab's SAST (Semgrep) has nothing to report: a retry's jitter comes from the system's
  random source, and reading an analyzer result's XML, which refuses a document type first,
  is marked a false positive for it as it is for ruff.

## 0.8.0

### Added

- `ldo terraform sort` puts a Terraform module's variables (`variables.tf`, `--inputs`) and
  outputs (`outputs.tf`, `--outputs`) in name order, as terraform-docs lists them, then runs
  `terraform fmt` (or `tofu fmt`). It reads blocks as Terraform does, so a `}` in a heredoc
  or a string never ends one, one-line blocks sort too, and comments above a block move with
  it while the rest of the file stays as it was. `-r` takes the folders beneath too, and
  `--check` changes nothing and exits 3 when a file is out of order.
- `ldo terraform docs` writes a module's README from its `HEADER.md` and terraform-docs
  (found on `PATH`, with the module's own `.terraform-docs.yml` when it has one); `-r` takes
  each folder beneath with a `HEADER.md`, and `--check` exits 3 when a README is out of date.
- `ldo planner add-rollup PLAN --bucket NAME` raises one task a month summing up that month's
  Message Center posts (`Message Center rollup: 2026-09 (12 messages)`, with the counts by
  severity, service and category and a line for each post), and brings one the plan has
  already up to date. Like `add-news`, it only says what it would do without `--write`.
- `just rebrand --accent "#RRGGBB"` sets the colour of an `-o html` page's header, so a
  renamed copy's reports carry its own colour.

### Changed

- `ldo planner add-news` raises tasks as Microsoft's own Message Center sync to Planner lays
  them out: titled `[Service] Title [MC1183010]`, the notes starting with the post's id,
  published date, category and tags, then its link and text. It counts a task titled that
  way as the post's, so a board that sync fills gets no second task for a post.
  `--layout short` raises them as 0.7.0 did (`MC1183010: Title`).

## 0.7.0

### Added

- `xdr analyzer` reads MDE Client Analyzer results, one or many: the zip the analyzer
  writes on Windows, or the support tool's on Linux and macOS, the folder it unpacks to,
  or the results XML. Each device's findings come errors first, with `--severity` to keep
  the worst, `--guidance` for what to do, and `--facts` for its OS, versions and services.
  Nothing is sent anywhere or unpacked to disk. See
  [MDE Client Analyzer results](docs/defender.md#mde-client-analyzer-results).
- `-o html` writes any data command's table as a styled page that stands alone: the
  command, counts of what is ok, needs attention or failed, the command's notes, and a
  table that sorts, filters and copies as CSV, in light or dark. In a terminal it is
  written to a file here and opened in the browser; redirected, to stdout. Nothing is
  fetched, and it is loaded only when asked for. See
  [HTML reports](docs/configuration.md#html-reports).
- `jira` and `confluence` read Atlassian Cloud as your own account, with an API token
  (`JIRA_INSTANCE`, `JIRA_EMAIL` and `JIRA_TOKEN`, or `[atlassian]` profiles): Jira issues
  by JQL or project, one issue with its description as Markdown, and projects; Confluence
  spaces, pages, one page as Markdown, and CQL search. See
  [Jira and Confluence](docs/atlassian.md).
- `news` reads the Microsoft 365 Message Center: posts by change date (`--date today`,
  `29/09/2026`, a span, `last 7d`, or `--since 7d`), by part of a service's name
  (`--service xdr`), the security services at once (`--security`), category and major
  change, and one post with its text as Markdown. It needs `ServiceMessage.Read.All`, so
  your own app registration.
- `planner` reads Planner plans, buckets and tasks, and `planner add-news PLAN --bucket NAME`
  raises a task for each Message Center post the plan has none for yet (by the post's id at
  the start of a task's title), with its link and text. It only says which without
  `--write`, the one change it makes. See [Message Center and Planner](docs/message-center.md).

### Fixed

- A Graph service that is not on in the tenant (`TenantDisabled`, as Planner answers
  without a licence that includes it) says so, rather than blaming a missing permission.

## 0.6.4

### Fixed

- `azure automation logs` and `output` refused a job a schedule started, whose id is
  `SCH_`, two GUIDs and a timestamp joined by underscores, as "not a job id", even when
  they picked the newest job themselves with `--runbook`.

## 0.6.3

### Fixed

- `azure automation jobs`, `logs` and `output` stopped at the second page of a busy
  account's jobs, or of a long job's logs, with "refusing to send a token to
  https://management.azure.com:443": Resource Manager's next links name the port HTTPS
  uses anyway. A next link now has to match the service's scheme, host and port, the
  default port being the same as none, and one with a user name before its host is
  refused.

## 0.6.2

### Added

- The container image builds behind a package proxy: `--build-arg PACKAGE_INDEX=URL` takes
  every Python package from that index, each checked against `uv.lock`'s hash, with the
  index's login as a build secret (`--secret id=netrc,src=FILE`) that never reaches a
  layer, and a certificate bundle for an index behind your own authority
  (`--secret id=ca-bundle,src=FILE`); `--build-arg DEBIAN_UPGRADE=false` leaves out the
  Debian updates where the mirrors cannot be reached. See
  [Container images](docs/containers.md#behind-a-package-proxy).

## 0.6.1

### Added

- A picture in the welcome banner: `just rebrand --banner-picture FILE` draws a logo above
  the banner's words in its own colours, two pixels to a character with half blocks, and
  in plain ASCII where there is no colour. See [Rebranding](docs/rebranding.md).
- Colours as `#RRGGBB` (and behind the text as well as in front) for anything the tool
  styles: exact where the terminal shows 24-bit colour, else the nearest of the 256.

### Fixed

- `just rebrand` to a name that sorts elsewhere (one before `fakes`, an error class before
  `ConfigError`) sorts the imports and `__all__` again, so its own checks pass; the prefix
  on its own (`` `LDO_` ``) and hyphenated names (`ldo-azure`) are renamed too, and shell
  scripts are rewritten with the rest. Two lines that a longer display name or prefix
  pushed past the line length have room now.
- `ldo logicapp validate` names its probe workflow after the command, not a fixed `ldo`.

## 0.6.0

### Added

- A MET column in `ldo devices check` and `watch`: how many of its checks each device meets,
  `4/4` when complete, so `--sort met:desc` puts the complete devices first.

### Changed

- A warning from the library reads as the command's own do (`warning: ...`, in colour on a
  terminal), without the time and the logger's name; `-v` shows them again.

### Fixed

- The warning about rows hidden or filtered out in Excel counts each name once, where a name
  on several rows counted each time, says `--where` is the way to pick rows, and is not
  given when `--where` picked them.

## 0.5.2

### Added

- Steering files for Kiro in `.kiro/steering/`, one for each section of `AI.md`: the
  product, the stack, the layout, the code, the tests, the docs, releases and the pitfalls,
  each loaded always or only while a file it covers is open. `just ai` writes them from
  `AI.md`, with `AGENTS.md`, and a test keeps them in step, so there is still one file to
  edit.

## 0.5.1

The changes below, and those in the release candidates 0.5.1rc1 to 0.5.1rc3.

### Added

- Each release is also published to the GitLab copy of the repository,
  [gitlab.com/libre-devops/python-helpers](https://gitlab.com/libre-devops/python-helpers):
  the wheel and sdist to its package registry, both images (`linux/amd64`) to its container
  registry, and a GitLab release. The repository is mirrored there automatically, and its
  GitLab CI runs the same checks as GitHub's.
- `--where "COLUMN=VALUE"` (or `!=`) on every command that reads names from a file: only the
  rows of the CSV or workbook where another column holds that value, e.g.
  `ldo devices watch -f plan.xlsx --column FQDN --where "Scheduled Date=today"`. Repeatable,
  one column's values as alternatives. Dates can be `today`, `tomorrow`, `yesterday`,
  `2026-09-25`, or UK or US (`25/09/2026`, `09/25/2026`), and spans of them
  `2026-09-01..2026-09-14` (either end may be left open), `last 7d` and `next 7d`. A date
  that could be UK or US is read as its span or its column shows, or refused.
- `keyvault expiry` takes `-f FILE` with `--column`, `--sheet` and `--where`, as the device
  commands do.

### Changed

- A date or time cell in a workbook reads as the day or time it shows (`2026-09-25`,
  `09:00:00`), where it read as the number Excel keeps it as (`46290`).

### Removed

- `ldo keyvault expiry --all-vaults`. It sent a request to every vault in the tenant, and
  each one you cannot read refuses and logs it, which Defender for Key Vault can take for
  reconnaissance. Name the vaults you look after instead, as arguments or with
  `-f vaults.txt`. `ldo self-test` no longer sweeps vaults either: it checks one with
  `--vault NAME`.

### Fixed

- `ldo keyvault expiry` says when none of the vaults named could be read, and counts them
  as "checked in 0 of 3 vault(s)", where it said "0 vault(s)" as if there were none.
- A window you give shows as you gave it (`30d`, not `30d 00h`) in `keyvault expiry`,
  `xdr stale`, `xdr alerts`, `entra app-credentials` and `entra sign-ins`.
- `ldo self-test` explains a command that exited 1 by the warnings it wrote, with their
  hints, not by its last line (often only its summary), and says how many cases it left
  out for want of `--device`, `--user`, `--group` or `--workspace`.

## 0.5.1rc3

### Added

- `ldo azure parse-id ID...`: split Azure resource ids into their parts, offline: the
  subscription, resource group, name, type, the resources above a child resource, and what
  an extension resource is on; management group ids too. `-o json` has the keys Terraform's
  `provider::azurerm::parse_resource_id` gives, plus `id` and `management_group_name`. Ids
  come from arguments, stdin or `-f`.
- `--workspace` on `ldo logs query` and `ldo logs ingestion` takes a workspace's resource id
  or its name as well as its Workspace ID (the GUID), and looks the Workspace ID up, with a
  note saying which workspace it found. The resource id of anything else is refused, saying
  what it is the id of.
- A profile's `workspace` key, which takes any of the three the same way. `workspace_id`
  still works, for the Workspace ID alone, and now says so when given the resource id.
- For library use: `microsoft.resource_ids` (`parse_resource_id`, `ResourceId`),
  `microsoft.workspaces` (`workspace_ref`), `AzureClient.workspace()` and
  `LogAnalyticsWorkspace`.
- `ldo self-test` shows each failure in full, with its hint, after the table, which cuts
  long details short.

### Fixed

- `ldo xdr timeline --endpoint` failed with HTTP 400: the Defender for Endpoint API has no
  alert tables. Alerts are now left out there, with a note, and `--type alert --endpoint` is
  refused with the reason.
- A Graph refusal for a missing Entra ID P1 or P2 licence, or for a user without one of the
  roles an API is limited to (sign-in logs, for one), now says which, not only that a
  permission is missing.
- Automation account ids, Defender for Cloud assessments and PIM scopes are read with the
  same resource id parser, so each part is checked the same way everywhere.

## 0.5.1rc2

### Added

- `ldo xdr timeline DEVICE`: a device's events, newest first, as the portal's timeline shows
  them: processes, network connections, files, registry, logons, image loads, other device
  events and alerts, with `--type` to choose, a window (`--since`, `--today`, `--from` and
  `--to`) and `--limit`. Defender has no API for the timeline itself, so this is one Advanced
  Hunting query over the device tables, through Graph or `--endpoint`; the docs say what
  that means (30 days, a row limit, the events without the portal's extras).
- `ldo xdr detections list`, `show` and `export`: Defender XDR's custom detection rules, the
  detections Sentinel runs from the Defender portal, read through Graph. `list` exits 3 when
  Defender has turned a rule off itself (`autoDisabled`), the one sign of failing runs left
  once the legacy `lastRunDetails` goes on 2026-10-01. `export` (and `show --yaml`) writes
  each rule as a YAML file for terraform-msgraph-xdr-custom-detection-rules, in its folder
  layout, checked against its schema, with `TODO(export)` comments for what needs review.
- `ldo logs ingestion`: which tables a workspace is receiving, from its `Usage` table: when
  each last got data, for how long it has been quiet, and its GB and billable GB. Quiet
  tables come first, and it exits 3 when there are any.
- `--from` and `--to` take a time as well as a day: `--from 2026-09-24T09:00 --to
  2026-09-24T12:30`, local time, or UTC with a `Z`. For `xdr incidents` as well.
- `-o tsv` on every data command: tab-separated values, one row a line, with no header, as
  the Azure CLI's `-o tsv`, for shell pipelines. A tab or line break inside a value becomes a
  space.
- `--colour` and `--no-colour` (or `--color`, `--no-color`) before any command: colour, or
  none, whatever the output is, e.g. for `less -R`. `FORCE_COLOR` turns colour on too.
- `--sort COLUMN[:desc]` and `--unique COLUMN` on every list, by the column names the table
  shows: `ldo xdr vulns web01 --sort severity:desc --sort cvss:desc`, or
  `ldo xdr machines -f hosts.txt --sort "last seen:desc" --unique device`. Numbers, versions,
  severities and dates sort as such, names naturally (`web2` before `web10`), blanks last.
  For the table, CSV and TSV; JSON is left for `jq`.
- `core.sorting` (`sort_records`, `unique`, `natural_key`) and `core.colour` (the colour
  decision, ANSI styles, coloured JSON), for library use as well as the CLI.
- For library use: `GraphServiceClient` and `ArmServiceClient` (`microsoft.api_clients`)
  and `core.http.ServiceClient`, which every client now builds on, so each has `create`,
  `for_profile` and `with` alike (ServiceNow's `TableClient` gains `with`); `core.fields`
  for reading API JSON; `core.util.require_guid`. `ApiClient(network_settings=...)` gives one
  client its own proxy and certificates; `EntraClient.look_up_devices` looks names up and checks group membership in
  one call; `core.probe` holds the network test's probe; `core.auth.Pkce` the proof key a
  browser sign-in uses.

### Security

- `ldo network test` printed a proxy address's password (`http://user:password@proxy`, as
  `HTTPS_PROXY` often holds) in its table, its JSON and its hints. Proxy addresses are now
  shown as `user:***@` everywhere; the real one is still what calls go through.

### Fixed

- Two commands signing in at once (two terminals, say) could lose one's kept sign-in, or
  fail on a shared temporary file. The token cache is now changed under a lock file.
- Names and ids checked before they go into a URL (machine ids, job and stream ids, vault
  and Logic App names, profile names) let a trailing line break through. They no longer do.
- `entra devices` lists a name's devices most recently signed in first, so the ones marked
  as older records are older.
- `network test` reads a TLS-inspecting proxy's certificate through a proxy that wants a
  user and password, as the calls themselves do.

### Changed

- `pim settings -o json` writes snake_case keys with real values (`"requires_mfa": true`,
  `"max_activation": "PT8H"`), as every other command's JSON does. It wrote the table's
  labels (`"Needs MFA": "yes"`). Every command's JSON shape is now held by a test.
- Something given that cannot be used (a malformed id, an empty query, an unknown
  severity or resource) is an `InputError` everywhere, for library callers catching it; a
  profile that cannot do what was asked is a `ConfigError`.
- On a terminal, a table's last column is cut to fit the window, with an ellipsis, so a long
  message (an error's detail, say) no longer wraps across the table. Piped, redirected,
  CSV, TSV and JSON output keep every character.
- `self-test`'s progress lines line up, whatever the count.
- The code is checked harder: mypy in strict mode, ruff's security rules, a complexity limit
  of 10 per function (the device checker, the token checks and several commands are split
  into named steps), and a docstring on every public module, class and function. The API
  clients share their setup, models read API JSON one way, and the devices, entra, logicapp
  and xdr commands are split into a module per area. None of it changes what a command
  does, and a test now proves that for every command's JSON.

## 0.5.1rc1

### Added

- `ldo self-test` (hidden from `--help`): runs every read-only command against a device,
  user and group you name, discards their output, and reports each as ok, attention,
  refused, usage or CRASH, a crash with the lines of `ldo` it came through. `--report`
  writes it all to a file. For trying a build in a real tenant before a release.

### Fixed

- `xdr vulns` (and anything showing a date) crashed with `OverflowError` on Defender's
  "not known" date, `0001-01-01`. Such dates now show as `-`, and a date the platform cannot
  convert to local time is shown in UTC rather than failing.
- A short name found nothing when Defender (or Entra) knows the device by its FQDN. It is
  now looked for as the first label of one: `web01` finds `web01.corp.example`, never
  `web010.corp.example`. `xdr machines` marks such a match `prefix`.

## 0.5.0

### Added

- Corporate proxy support. Every HTTPS call, and every `az` `ldo` runs, follow one set of
  rules: loopback and the metadata endpoint always direct, then `no_proxy` and `NO_PROXY`,
  then `LDO_PROXY_ADDRESS`, the config file's `proxy`, `HTTPS_PROXY` / `HTTP_PROXY` /
  `ALL_PROXY`, and the operating system's setting. An address without a scheme means
  `http://`, as for cntlm and Px, which sign in to an NTLM or Kerberos proxy for you.
- The operating system's certificate store is trusted by default, with the public roots
  and the config file's `ca_bundle`, in one bundle the Azure CLI is handed as
  `REQUESTS_CA_BUNDLE` too, so both work behind a TLS-inspecting proxy whose root IT has
  installed. `LDO_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE` names a bundle to use
  exactly instead. No new dependency.
- `ldo network test`: asks Entra ID, Graph, Azure Resource Manager, Defender and each
  ServiceNow instance (and any `--url`) for an unsigned answer, and says which proxy each
  call used, which certificates are trusted, and what to try when one fails: a proxy's
  NTLM sign-in (cntlm or Px), a proxy that is not running, a TLS-inspecting proxy's
  certificate (with its issuer named), or a local proxy listening on 3128 or 3129.
- `AI.md`: instructions for AI coding assistants, read by Claude Code (through `CLAUDE.md`),
  GitHub Copilot (`.github/copilot-instructions.md`, and `AGENTS.md` for its coding agent)
  and Codex (`AGENTS.md`). `AGENTS.md` is written from it by `just ai`, and a test fails
  when it falls behind.

### Changed

- The README installs from PyPI (`uv tool install`, `pipx`, `uv pip` or `pip`), with a
  PyPI badge; installing a tag from GitHub is still shown.

### Fixed

- `ca_bundle` replaced the public roots rather than adding to them, so a host a proxy does
  not inspect (sign-in often is not) failed to verify, and it never reached the Azure CLI.
  It now adds to the public roots and the OS store, for both.


## 0.4.1

### Added

- Releases can publish to PyPI through trusted publishing, once the repository variable
  `PUBLISH_PYPI` is `true`: the same wheel and sdist, last, after the images and the GitHub
  release. The README PyPI shows has its relative links pointed at GitHub.

### Changed

- The package metadata links to the docs and the changelog, and its keywords name
  Graph, Sentinel, PIM, Logic Apps and ServiceNow.

## 0.4.0

### Added

- `ldo entra devices`: look devices up in Entra ID by name (arguments, stdin, or `-f` with
  a file or workbook column), and with `--group` check each is in an Entra group, named by
  its object id or display name. Each group's members are fetched once; nested membership
  counts unless `--direct`. Exits 3 when a device is missing, or not in every group.
- Defender device groups: `xdr machines` shows each machine's device group, and
  `devices check` and `watch` take `--device-group NAME` as an expectation.
- `ldo azure automation`: `accounts`, `jobs` (a runbook's recent runs, with `--runbook`,
  `--status`, `--failed` and `--since`), `logs` (a job's output, warning, error and other
  streams, oldest first, with why it failed; the newest job by default) and `output` (the
  job's output as text, for piping). An account is named by name or resource id. `jobs`
  and `logs` exit 3 on a failed job.

- `-o json` is coloured on a terminal (keys, strings, numbers, booleans, and brackets in
  the banner's rainbow by depth); piped, it stays plain JSON.
- `ldo json`: pretty-print JSON from stdin or a file, one document or JSON Lines, in
  colour on a terminal, with `--sort-keys`, `--compact`, `--indent` and `--colour`.
  `--yaml` writes YAML instead, with the standard library alone: strings a YAML reader
  could misread are quoted, and multi-line strings become `|` blocks.

- OTLP logs take the same variables as `Write-LdoLog`: `LDO_SERVICE_NAME`,
  `LDO_SERVICE_VERSION` and `LDO_DEPLOYMENT_ENVIRONMENT` for the resource, and
  `LDO_TRACE_ID`, `LDO_SPAN_ID` and `LDO_CORRELATION_ID` to put every record in a trace
  (an id that is not valid hex is left out). `OTEL_SERVICE_NAME` and
  `OTEL_RESOURCE_ATTRIBUTES` are read too.

### Changed

- With `--log-format otlp` or `json`, stderr holds only log records: the notes, warnings
  and errors `ldo` prints become records (an error's hint an attribute), so the stream is
  clean JSON Lines for a collector. Tested against OpenTelemetry Collector 0.161 through
  the `otlp_json_file` receiver, and `file_log` with the `otlp_json` connector.
- OTLP records use the semantic conventions' current attribute names,
  `code.function.name` (fully qualified) and `code.line.number`, in place of the
  deprecated `code.function` and `code.lineno`.

### Fixed

- Help text keeps its paragraphs together rather than breaking where the source lines
  did, and a test keeps help text free of what markdown would swallow.

## 0.3.0

### Changed

- The README is a short front page: what `ldo` does, a table of every command group, install,
  a quickstart and links. The detail moved to `docs/`, one page per area, with its prose cut
  down, and `ldo --help` links there.
- Hints that said "see the README" link to the page they mean.
- The justfile groups its recipes, drops the ones that only wrapped `just run` (`use`,
  `token`, `config-init`, `check-devices`, `watch-devices`), and adds `audit`, `secrets`,
  `build`, `lock`, `ci` (everything CI checks) and `release` (checks, then tags and pushes).
- The descriptions in `ldo --help`, the package metadata and the image labels name what the
  tool now covers.

### Added

- A test runs every `ldo` example in the README and docs with `--help`, checks every `just`
  example is a recipe, follows every link and anchor, and keeps the pinned install version
  in step with the release.

## 0.2.1

### Fixed

- The 0.2.0 release stopped before publishing the default image and the GitHub release:
  its arm64 build compiled the Azure CLI's 12,000 files under emulation and ran out of
  time. The Azure CLI's bytecode is now compiled on the build machine's own platform (it
  is the same on every architecture), in seconds. Only `0.2.0-slim` was published.
- Every push and pull request now builds both architectures, so a build that fails only
  under emulation is caught before a release.

### Security

- The default image's Azure CLI now runs cryptography 50.0.1 (CVE-2026-69247,
  CVE-2026-69248 and CVE-2026-69249). Azure CLI 2.90.0 pins msal 1.36.0, which caps
  cryptography below 49, so msal 1.39.0 is forced as well until Microsoft moves the pin.
- `config init` creates the config file readable only by you, rather than narrowing it
  after writing.

### Changed

- The container scan reports findings that have a fix to the Security tab. The full list,
  unfixed Debian findings included, is kept with each run as the `trivy-<variant>`
  artifact.
- Code scanning findings in the tests and scripts are fixed: URL checks compare the host,
  calls with side effects are made before they are asserted, protocol methods have
  docstrings rather than empty bodies, and the ServiceNow runtime no longer imports the
  runtime that imports it.

## 0.2.0

### Added

- Names from Excel workbooks: `-f` reads `.xlsx`, `.xlsm`, `.xltx` and `.xltm` as well as
  text and CSV, for example `ldo devices check -f plan.xlsx --column FQDN`. `--sheet` picks
  the tab; without it, the one visible sheet with the column is used. A header may sit
  below title rows, in CSV files too. Hidden and filtered rows are read, with a warning.
  The reader is the standard library alone: values as Excel saved them, no formulas
  recalculated, no macros run, and each part size-capped with document type declarations
  refused. Legacy `.xls`, `.xlsb`, `.ods` and password-protected files get a hint to save
  as `.xlsx` or `.csv`.
- Container images on GitHub Container Registry, for `linux/amd64` and `linux/arm64`: the
  tool with the Azure CLI (`latest`), for signing in as yourself, and the tool alone
  (`slim`), on a digest-pinned `python:3.14-slim` base, as an unprivileged user. Floating, exact and immutable stamped
  tags, with build provenance and SBOM attestations.
- A patching pipeline for the images: every build is smoke tested and scanned with Trivy
  (fixed high or critical findings fail the `slim` image; fixed critical ones fail the
  default image), a weekly run rebuilds the latest release with the newest Debian security updates
  and republishes only when a package changed, and Dependabot keeps the base images and the
  Azure CLI's lock file current.
- `just image`, `image-slim`, `image-run` and `image-scan`, and `just coverage`.
- Line and branch coverage in CI, failing below a floor set in `pyproject.toml`.
  The README's coverage badge comes from CI too: `badges.yml` publishes the total to a
  `badges` branch after each passing run on main, with no third-party service.
- Signing in again when a sign-in lapses. When the Azure CLI's refresh token has run out
  (a sign-in frequency policy, 90 days unused, a password change, a revoked session, new
  MFA), the error now names the cause (`ReauthRequired`, with the Entra ID code
  explained), and on a terminal the tool offers to sign the Azure CLI back in to that
  tenant, then carries on and restores the active account. `devices check` and `watch`
  ask on the main thread and repeat a pass a lapse interrupted. `LDO_REAUTH=device-code`
  or `off` changes or stops the question; scripts and CI never see it.
- An `interactive` or `device-code` profile now keeps its refresh token between
  commands, so you are not asked to sign in for each one. `token_cache` picks where:
  `file` (the default: plaintext, 0600, refused if other accounts can read it, and it
  works headless), `keychain` (macOS Keychain or the Linux Secret Service through the new
  optional `keychain` extra, and DPAPI on Windows) or `memory` (nowhere, as before).
  `ldo entra sign-out` forgets it. Access tokens are never kept.
- `ldo graph`: a fast way to read Microsoft Graph with a profile's sign-in. `whoami` (who
  the token is for, its scopes or roles, its expiry), `token` (as `entra token graph`),
  `get` for any path or pasted Graph URL (paging with `--all` and `--limit`, `--select`,
  `--filter`, `--search`, `--count`, `--orderby`, `--expand`, `--top`, `--beta`, and
  `ConsistencyLevel` when an advanced query needs it), `get-user`, `get-device`,
  `get-group`, `get-app` and `get-sp` by name or id, and `hunt`. Read-only throughout.
- `ldo devices av-signature` (and `ldo device av-signature`): the Defender Antivirus
  signature, engine and platform versions of devices, their antivirus mode and Defender's
  definitions check, from a built-in hunting query, through Graph or with `--endpoint`.
  Names come as for `devices check`, `-f` workbooks included. `--at-least` flags older
  signatures, `--show-query` prints the KQL, and it exits 3 for a device not found, out
  of date or behind.
- `ldo xdr hunt` now runs through Graph's `runHuntingQuery`, covering every Defender XDR
  table (email, identity, cloud apps and alerts as well as devices), with `--timespan`;
  `--endpoint` keeps the Defender for Endpoint API, which the Azure CLI's sign-in can use.
- `ldo logicapp`, ported from the LibreDevOpsHelpers LogicApps module, for Consumption
  Logic App workflows (Sentinel playbooks among them): `check` (the offline contract checks,
  a gate with `--strict`), `params`, `references` (connection keys used and whether wired),
  `connections`, `order` (deploy tiers from dispatch actions), `diff` (across shapes),
  `defaults` and `rewrite` (lifting between estates), `export` (deployed workflows to
  files) and `validate` (the resource provider's verdict, deploying nothing). Templates
  with unrendered Terraform tokens are read as they are.
- `ldo xdr incidents top`, `latest`, `list`, `summary` and `show`: Defender XDR's incident
  queue through the Graph security API, Sentinel's incidents included in the unified
  platform. Built-in windows (`--today`, `--yesterday`, `--since`, and `--from`/`--to` for
  between days, taken whole in local time, or `--updated` for last updates), with
  `--status`, `--severity`, `--source sentinel` (and the other Defender services) and
  `-n`. `show` gives the alerts, devices, users and the portal link. Needs
  `SecurityIncident.Read.All`, which `entra token` now checks for.
- ServiceNow: `ldo snow sign-in`, `sign-out`, `whoami`, `token`, `instance` and `apps`,
  and a `[servicenow]` config section (or just `SNOW_INSTANCE_URL` and friends). Sign-in
  is OAuth through an application registry entry: in a browser, pasting back where it
  lands (single sign-on, MFA and headless machines included), or with a password once;
  the refresh token, and a client secret typed in at sign-in, are kept in the private
  file. `auth = "basic"` remains for instances that allow it, and a 401 explains
  ServiceNow's new block on basic sign-in for interactive accounts.
- An `interactive` profile signs in with a device code when no browser can be opened
  (a headless machine), as the Azure CLI does.
- A 401 is retried once with a new token, and a claims challenge (continuous access
  evaluation) gets a hint to sign in again. `interactive` and `device-code` profiles say
  why they are signing in again.

### Changed

- The tests now mirror the package (`tests/core`, `tests/microsoft/<feature>`, `tests/cli`,
  `tests/cli/commands`), with the shared fakes split into a `fakes` package, one module per
  concern; a test keeps the two trees in step. Many more CLI paths are tested.
- A release now publishes the container images before the GitHub release, so a release
  never exists without them.
- The README opens with the Libre DevOps logo and centred badges, as the organisation's
  profile does, with a rule between sections.

### Fixed

- `just use` and `just token` ran commands that had moved under `az` and `entra`.
- Four CLI tests failed in GitHub Actions, where Typer styles and wraps usage errors; they
  now compare the message's plain text.
- A sheet test's 70,000 character id failed on Windows, which caps an environment
  variable (pytest's `PYTEST_CURRENT_TEST`) at 32,767 characters; its cases have short ids.

### Security

- CI's dependency audit now covers the optional extras too.

## 0.1.0

First public release.

### Added

- `ldo` command line tool, installed as a console script, with command groups for `az`,
  `entra`, `xdr`, `intune`, `azure`, `keyvault`, `logs` and `devices`.
- A config file at `~/.config/ldo/config.toml` with a section per vendor. Microsoft
  profiles live under `[microsoft.profiles.<name>]`: named tenants, optionally pinned to a
  subscription, in the `public`, `usgov` or `china` cloud. `config init` writes a template
  and `config path` shows where it is.
- Credentials: the Azure CLI (the default), client secret, workload identity (a federated
  token file, or GitHub Actions OIDC) and managed identity (App Service and IMDS). Secrets
  come from the environment, never the config file.
- `profiles` to list every profile; `az use` and `az whoami` to switch the Azure CLI
  between profiles and show the active account.
- `entra token` and `entra inspect-token` to get or decode an access token and check its
  expiry, issuer, audience and tenant, and which features its scopes or roles cover.
- `devices check`, a fast parallel check of many devices against expectations (in Entra,
  onboarded and active in Defender, tagged, in groups, enrolled and compliant in Intune);
  `devices watch`, which repeats it until complete within an interval, timeout and pass
  limit you set; and `devices show`, one device across services with what looks wrong.
- `entra device-groups`, `group-devices`, `group-members`, `user-groups`, `user-roles`
  (active and PIM-eligible), `sign-ins`, `app-credentials` and `ca-policies`.
- `xdr machines`, `stale`, `alerts`, `vulns`, `indicators` and `hunt` (Advanced Hunting).
- `intune devices`.
- `azure subscriptions`, `resource-graph`, `rbac`, `secure-score`, `recommendations` and
  `defender-plans`.
- `keyvault expiry`, reading metadata only, for named vaults or every vault found through
  Resource Graph.
- `logs query` for Log Analytics and Sentinel workspaces.
- `pim eligible`, `active` (with `--permanent-only` for standing access), `requests`,
  `approvals` and `settings`, across Azure resource roles, Entra roles and PIM for Groups,
  for the signed-in user or a named one. An area that cannot be read is a warning, not a
  failure. Everything reads; nothing activates or approves.
- `interactive` (browser, with PKCE) and `device-code` sign-in for your own public client
  app registration, for delegated scopes the Azure CLI's token lacks. Tokens and refresh
  tokens stay in memory for the one command.
- `-o table|json|csv` on every data command; names from arguments, stdin, text files or a
  CSV column; `--log-format text|json|otlp` and `--log-level`, which read the same
  `LDO_LOG_FORMAT` and `LDO_LOG_LEVEL` variables as LibreDevOpsHelpers.
- Exit code 3 when a command ran and found something that needs attention, so scheduled
  jobs can alert on findings.
- `welcome`, and a Libre DevOps unicorn banner (traced from the logo, coloured in diagonal
  bands) on bare `ldo` and `config init`, shown only on a terminal.
- `just rebrand`, which renames the command, package, distribution, environment variable
  prefix, error class, repository links and banner for use under another organisation's
  name, with every name a parameter.
- CI that scans every commit for secrets (gitleaks), audits the locked dependencies
  (pip-audit), tests on Python 3.11 to 3.14 and on Windows and macOS, and builds once; and a
  release workflow that publishes that build as a GitHub release when a version tag is
  pushed.
- Importable packages laid out by vendor (`core`, then `microsoft` and its features), with
  the layering between them enforced by a test.
