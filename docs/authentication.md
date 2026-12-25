# Signing in

[Back to the docs](README.md)

`ldo` works as you: it signs in with your own account and can read only what you can.

## As yourself

| `auth` | When | Needs |
| --- | --- | --- |
| `azure-cli` (the default) | almost always: it reuses the sign-in you already have | `az login` |
| `interactive` | commands whose scopes the Azure CLI's token never carries: PIM on Entra roles and groups, incidents, Graph hunting | `client_id` of [your own app](#your-own-app-registration); signs in in a browser |
| `device-code` | the same, over SSH, in WSL, in a container, anywhere without a browser | the same `client_id`; you enter a code at the device login page |

```bash
ldo az use prod-tenant       # switch the Azure CLI to a profile, signing in when needed
ldo az use prod-tenant --device-code
ldo az whoami                # the Azure CLI's active account, and the profile it matches
ldo entra sign-out -p pim    # forget an interactive or device-code profile's kept sign-in
```

Tokens are requested per tenant, so `az use` is optional: a profile for another tenant works
without switching. An `interactive` profile falls back to a device code when no browser can
be opened.

## Automation

Unattended jobs can run the same commands with an identity of their own:

| `auth` | For | Needs |
| --- | --- | --- |
| `client-secret` | a job with an app registration and a secret | `client_id`, and the secret in `AZURE_CLIENT_SECRET` |
| `workload-identity` | CI and Kubernetes, with no secret at all | `client_id`, and a federated token from `AZURE_FEDERATED_TOKEN_FILE` or GitHub Actions OIDC |
| `managed-identity` | code on an Azure host | nothing, or `client_id` for a user-assigned identity |

These never lapse: every token is a fresh exchange. In GitHub Actions, give the job
`id-token: write` and the app registration a federated credential for the workflow:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - run: uv tool install libre-devops-helpers==0.23.0
  - run: ldo --config .github/ldo.toml entra app-credentials -p ci --expiring 30d
```

## When a sign-in lapses

Access tokens last about an hour and are renewed for you, five minutes before they expire,
so a two-hour `devices watch` carries on by itself. A 401 drops the cached token and retries
once. Your sign-in behind them lasts days or weeks, but Entra ID ends it in cases no code can
avoid:

| Cause | Entra ID code | Again? |
| --- | --- | --- |
| a sign-in frequency policy (every 8 hours, say) | AADSTS70043, AADSTS70044 | yes, on that schedule |
| unused for too long (90 days) | AADSTS700082 | only after a long gap |
| a password change or expiry | AADSTS50132, AADSTS50133, AADSTS50055 | no |
| revoked by an administrator, or "sign out everywhere" | AADSTS50173 | no |
| MFA newly required, expired, or not set up | AADSTS50076, AADSTS50078, AADSTS50079 | depends on the policy |

The error names the cause. On a terminal, `ldo` offers to sign the Azure CLI back in to that
tenant and carries on, then restores whichever account was active. `devices check` and
`watch` ask between passes and repeat the pass a lapse interrupted. Scripts and CI never see
the question. `LDO_REAUTH=device-code` uses a device code; `LDO_REAUTH=off` never asks.
`interactive` and `device-code` profiles sign in again by themselves, and say why.

After activating a role in PIM, the Azure CLI may hand out its old token (and old
permissions) for up to an hour; an `interactive` or `device-code` profile starts each command
with a new one.

## Keeping a sign-in

An `interactive` or `device-code` profile keeps its refresh token, so the next command signs
in without asking. Access tokens are never kept. `token_cache` on the profile says where:

| `token_cache` | Kept in | Use it on |
| --- | --- | --- |
| `file` (the default) | `~/.local/state/ldo/refresh-tokens.json` (`%LOCALAPPDATA%\ldo` on Windows), readable only by you | your own machines, headless or not |
| `keychain` | macOS Keychain, the Secret Service on Linux, or a DPAPI-encrypted file on Windows | a desktop where you want it locked away |
| `memory` | nowhere: gone when the command ends | shared machines and jump hosts |

A refresh token is as good as your sign-in to that app until it expires or is revoked. The
file is the trade the Azure CLI makes on Linux: fine on a machine that is yours. A cache file
other accounts can read is refused, as ssh refuses a readable key. Commands running at once,
in two terminals, say, take turns to change the file (a lock file sits beside it), so
neither loses the other's sign-in. `keychain` on macOS and
Linux needs the `keychain` extra:

```bash
uv tool install "libre-devops-helpers[keychain]"
```

## Secrets in the keychain

A password, an API token or a client secret can stay in the operating system's own store, so it is
neither in the config file nor exported in every shell:

```bash
ldo secret set snow-dev             # asks for it, without showing it
ldo secret list                     # what your profiles name, and whether each is saved
ldo secret get snow-dev             # is it saved? (--raw prints it, for piping)
ldo secret delete snow-dev
```

Then the profile gives the name, never the secret:

```toml
[servicenow.profiles.dev]
instance = "dev12345"
auth = "basic"
username = "admin"
password_keychain = "snow-dev"
```

| Setting | On | The variable that wins when it is set |
| --- | --- | --- |
| `password_keychain` | a ServiceNow profile | `SNOW_INSTANCE_PASSWORD`, or its `password_env` |
| `client_secret_keychain` | a ServiceNow profile | `SNOW_CLIENT_SECRET`, or its `client_secret_env` |
| `client_secret_keychain` | a Microsoft profile with `auth = "client-secret"` | `AZURE_CLIENT_SECRET` |
| `token_keychain` | an Atlassian profile | `JIRA_TOKEN`, or its `token_env` |

The variable winning means a pipeline needs no keychain, and nothing changes for one that sets it. It
wins for every profile that reads it: when you have two instances, leave it unset, or give each profile
a `password_env` of its own.

| On | It is kept in | Needs |
| --- | --- | --- |
| Windows | Credential Manager, as a generic credential called `ldo:snow-dev` | nothing |
| macOS 10.15 or later | your login keychain, as the account `snow-dev` of the service `ldo` | nothing |
| Linux | the Secret Service: GNOME Keyring, KWallet, or KeePassXC with its Secret Service integration on | `secret-tool` (`libsecret-tools` on Debian and Ubuntu, `libsecret` on Fedora and RHEL) and an unlocked keyring |

- On Windows, one added by hand works too: Credential Manager > Windows Credentials > **Add a generic
  credential**, with `ldo:snow-dev` as the address, or `cmdkey /generic:ldo:snow-dev /user:me /pass`.
- `ldo-go` and the LibreDevOpsHelpers PowerShell module read the same entries.
- Only your own account can read it, but any program running as you can. It keeps a secret out of files,
  shell history and other people's reach. It does not protect it from malware on your machine.
- A secret comes back exactly as it was given. `ldo` reads it back when it saves one, and refuses one too
  long to keep: 1,280 characters on Windows, 1,900 bytes on macOS, 8,191 bytes on Linux.
- To save one from a script or another tool, pipe it in: `some-tool | ldo secret set snow-dev --stdin`.
  Windows PowerShell 5.1 changes letters such as `ä` into `?` when it pipes to a command. PowerShell 7
  does not.
- Containers and servers usually have no keyring running, so use the variable there. Nor has WSL, which
  can [use one that Windows keeps](#secrets-from-a-password-manager).

## Secrets from a password manager

A profile can give the command that prints a secret instead: a password manager's, a vault's, or a script
of your own. `ldo` runs it when it needs the secret, uses what it prints, and keeps that nowhere.

```toml
[servicenow.profiles.dev]
instance = "dev12345"
auth = "basic"
username = "admin"
password_command = ["op", "read", "op://Work/ServiceNow/password"]
```

The settings are `password_command`, `client_secret_command` and `token_command`. They go on the same
profiles as the keychain ones above, in place of them, and the same variables win over them.
`ldo secret list` shows the program that each would run, without running it. `ldo-go` has them too.

| The secret is in | The command |
| --- | --- |
| 1Password | `["op", "read", "op://Work/ServiceNow/password"]` |
| Bitwarden | `["bw", "get", "password", "ServiceNow dev"]`, in a shell where `BW_SESSION` is set, as `bw unlock` says how to |
| KeePassXC | `["keepassxc-cli", "show", "-s", "-a", "Password", "/home/you/work.kdbx", "ServiceNow"]`, which asks for the database's password each time |
| pass | `["pass", "show", "snow-dev"]`, or `["sh", "-c", "pass show snow-dev \| head -n 1"]` for an entry with more lines |
| PowerShell SecretManagement | `["pwsh", "-NoProfile", "-Command", "Get-Secret snow-dev -AsPlainText"]` |
| Azure Key Vault | `["az", "keyvault", "secret", "show", "--vault-name", "kv-soc", "--name", "snow-dev", "--query", "value", "-o", "tsv"]` |
| Windows, and you are in WSL | `["ldo.exe", "secret", "get", "snow-dev", "--raw"]`, with `ldo` installed on Windows too, and the secret saved there. Or 1Password's `op.exe`, in place of `op` |

- It is a list: the program, then each of its arguments. No shell reads it, so nothing in it is expanded.
  Write `~` and variables out in full.
- It must print the secret and nothing else, on one line. Anything else is an error, and so is a command
  that fails, so what a locked password manager says is never sent as a password.
- It can ask you for what it needs, and has two minutes.
- Only your own config file can give one, in its usual place, and not a file given with `--config` or
  `LDO_CONFIG`. On Linux and macOS no other account may be able to write to it. Whoever can change that
  file can run a program as you, so look after it as you would a script.
- The program is found on `PATH`, or by its full path, and never in the current folder.
- On Windows, `az` and other `.cmd` files cannot be given a word with `"`, `%`, `!` or `^` in it. They and
  PowerShell can print letters such as `£` in an older encoding, which is refused. For PowerShell, put
  `[Console]::OutputEncoding = [Text.Encoding]::UTF8;` before the command.

## Your own app registration

The Azure CLI's token carries the scopes Microsoft chose, and the PIM, incident and hunting
scopes are not among them. For those, `ldo` signs in as an app registration of your own, made once
per tenant by someone who may grant admin consent. The Terraform in
[deploy/app-registration](../deploy/app-registration/README.md#making-it) makes it: a public client
with no secret, holding the delegated permissions of the areas you choose. By default those only read.
It prints the profile to put in the config file:

```toml
[microsoft.profiles.me]
tenant_id = "<tenant guid>"
auth = "interactive"            # or "device-code", where there is no browser
client_id = "<the app's id>"
```

To let `ldo pim`, `ldo xdr incidents`, `ldo planner` or `ldo copilot apps` change something with
`--write`, make the app with that area in `write_areas`, such as `write_areas = ["defender", "pim"]`.
[Areas](../deploy/app-registration/README.md#areas) lists every one and its permissions.

Graph insists on a ReadWrite scope even to list PIM requests, so `ldo pim requests` and `approvals`
need `pim` in `write_areas` too. `ldo` uses it to read, and for the one request `ldo pim activate` or
`deactivate` sends when given `--write`.
