---
inclusion: always
---

<!-- Generated from AI.md by 'just ai'. Edit AI.md, not this file. -->

# What this is

`ldo` (distribution `libre-devops-helpers`, import `libre_devops_helpers`): a fast CLI and library
for Microsoft (Entra ID, Defender XDR, Intune, Azure, Graph, PIM, Logic Apps, Automation), AWS,
Google Cloud, ServiceNow, and Atlassian (Jira, Confluence), with helpers for Terraform modules.
Its users are people signing in as themselves, usually through the Azure CLI, the AWS CLI or
gcloud; automation is second. It reads by default, and changes a tenant only with `--write`.
Everything reads, apart from `ldo az use`, which switches the Azure CLI's account,
`ldo planner add-news --write` and `add-rollup --write`, which raise and update Planner tasks,
`ldo xdr incidents assign`, `status`, `classify`, `close`, `comment` and `tag` with `--write`,
which change incidents, `ldo jira assign`, `transition`, `label` and `comment` with `--write`,
which change Jira issues, `ldo pim activate` and `deactivate` with `--write`, which activate and
deactivate a role of the signed-in user's own, `ldo copilot apps publish --write`, which publishes
an app package to the organisation's catalog, `ldo snow sir raise --write`, which raises a
ServiceNow security incident, and `ldo terraform sort`, `docs` and `policy fmt`, which change a
module's own files (`--check` only reads).
Never add a command that changes a tenant or an instance without being asked.
