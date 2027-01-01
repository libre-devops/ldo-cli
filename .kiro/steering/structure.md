---
inclusion: always
---

<!-- Generated from AI.md by 'just ai'. Edit AI.md, not this file. -->

# Layout and layering

```text
src/libre_devops_helpers/
  core/                 vendor-neutral: errors, config, brand, HTTP client, network (proxy
                        rules) and probe (testing the way out), trust (certificates), token
                        store, polling, inputs (CSV and Excel), logging, JSON and YAML
                        (reading, writing, checking, schemas, paths, merging), sorting,
                        colour, changes (the rules every command that writes shares)
  microsoft/            the shared Microsoft layer: clouds, credentials, tokens, profiles,
                        and the Graph and Resource Manager client bases (api_clients.py)
  microsoft/<feature>/  one package per API: entra, xdr, graph, azure, pim, detections ...
  microsoft/devices/    the one composite, using entra, xdr and intune
  aws/                  the AWS vendor, same shape: the AWS CLI's sign-in, signing, ARNs (arns.py)
  gcp/                  the Google Cloud vendor: gcloud's sign-in, secretless, never a key file
  servicenow/           the ServiceNow vendor, same shape
  atlassian/            the Atlassian vendor: jira/ and confluence/ on its shared layer
  terraform/            Terraform modules as files: hcl and reader (blocks), tools (terraform,
                        terraform-docs, tfpolicy), and sort/, docs/, coverage/ and policy/ on them
  cli/                  the ldo command: parses, calls a client, renders. No logic here.
                        A command group too big for one file is a package (devices,
                        entra, logicapp, xdr) whose modules each register their own commands.
```

`deploy/app-registration/` is Terraform for the app registration `ldo` signs in as, applied by
the person setting it up. It lists each area's permissions by hand, so a command that comes to
need another one needs it there, in its README and in its `terraform test` file too:
`tests/project/test_app_registration.py` holds the lists against the features' `REQUIREMENTS`.
`just terraform` checks and tests it.

`tests/project/test_package_surface.py` enforces the layering: `core` imports nothing of
ours, a feature imports only `core` and its vendor layer, `cli` sits on top. Cross-cutting
code (auth, HTTP, input parsing) goes in `core` or the vendor layer, never in a feature. A new
feature package needs its entry in that test, a `REQUIREMENTS` tuple, and a test folder.
