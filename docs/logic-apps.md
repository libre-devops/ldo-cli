# Logic Apps

[Back to the docs](README.md)

Tooling for Consumption Logic App workflows, Sentinel playbooks among them, ported from the
LogicApps module in LibreDevOpsHelpers. Most of it reads files and never touches the network.

```bash
ldo logicapp check templates/                   # every .json and .json.tftpl in the folder
ldo logicapp check router.json --connection azuresentinel --supplied tenant_id --strict
ldo logicapp check dist/ --schema                # against Logic Apps' own schema too
ldo logicapp schema --out wdl.schema.json        # that schema, corrected, for an editor
ldo logicapp params export.json --unsatisfied   # parameters that will have no value
ldo logicapp references dist/ --unwired         # connection keys used but never wired
ldo logicapp connections export.json            # resolved connections, managed identity or not
ldo logicapp order dist/                        # the deploy order, from dispatch actions
ldo logicapp diff dist/router.json raw/router.json
ldo logicapp defaults export.json --out portable.json
ldo logicapp rewrite export.json --replace rg-old=rg-new --out lifted.json
ldo logicapp export -g rg-soc-uks-dev-01 --out raw/     # deployed workflows to files
ldo logicapp validate export.json -g rg-soc-uks-dev-01  # Azure's verdict; nothing is deployed
```

`check` (an error, or with `--strict` any warning), `references` (an unwired key), `diff` (a
difference) and `validate` (a rejection) exit 3, so each can gate a pipeline. `validate` asks the resource provider, which type-checks the whole definition and
creates nothing.

## What the checks know

- **Shapes.** A definition arrives as the designer's code view, an ARM resource, or a bare
  template definition. A wrapper's `parameters` holds values; a bare definition's holds
  declarations. Every command unwraps first, so `diff` compares a code view with an ARM export
  of the same workflow cleanly.
- **Templates.** `.json.tftpl` files are read with their `${...}` tokens blanked, so their
  shape is checked without rendering. `$${` is the escaped literal. A token inside an
  expression is taken as a value, whatever it renders to.
- **Expressions.** Azure reads every expression when the workflow is saved, and refuses
  one it cannot read or one calling a function the language does not have
  (`InvalidTemplate`). `check` reads each one in the triggers, actions (however deep) and
  outputs, offline, and places what it finds at its line and column. See
  [Expressions](#expressions).
- **Parameters.** Every declared parameter needs a value by deploy time: a `defaultValue`,
  the wrapper, `--supplied` (what your deployment passes), or for `$connections` the
  deployment itself. A SecureString or SecureObject never comes from the wrapper.
- **Connections.** A definition names each connection by a key nothing checks until the
  workflow runs. `references` finds every key used, in triggers and nested actions, and says
  whether it is wired.
- **Order.** Azure checks a Workflow dispatch action's target when the caller is saved, so a
  caller deploys after what it calls. `order` works that out from the dispatch actions.

## Expressions

`ldo logicapp check` reads each expression as Azure does: a whole value starting with `@`
(`@@` writes a literal `@`), and each `@{...}` inside text (`@@{` writes a literal `@{`).
An expression is calls, text in single quotes, numbers, `true`, `false` and `null`, then
any indexing (`body('Read')?['value'][0].id`). The functions are the 137 of Microsoft's
[functions reference](https://learn.microsoft.com/azure/logic-apps/expression-functions-reference),
and `actionBody` and `actionOutputs`, read in any case, as the engine reads them.

```text
WORKFLOW  LINE  COLUMN  SEVERITY  RULE                         MESSAGE
router    13    24      error     expression-unknown-function  actions.Comment.inputs.body.message: concatt() is not a function the workflow definition language has: did you mean concat()?
router    52    28      error     expression-syntax            actions.Scope.actions.Link.inputs.uri: cannot read @concat('a', ): a value is needed, not ")" (character 14)
router    125   28      warning   expression-deprecated        actions.Audit.inputs[0].ref: decodeBase64() is deprecated: use base64ToString() instead
```

| Rule | Severity | What it finds |
| --- | --- | --- |
| `expression-syntax` | error | an expression Azure cannot read: a missing bracket or value, text never closed, an `@{` never closed, a function named without brackets, something the language has none of (`{`, `+`, `"`) |
| `expression-unknown-function` | error | a function the language does not have, naming the one meant when one is close |
| `expression-deprecated` | warning | a function Microsoft has deprecated (`decodeBase64`, `parse`), naming the one to use |

A missing bracket is reported where the expression ends, as that is where it becomes
unreadable; the character number counts in the expression as written, `@` and all. An
action's `description` and `metadata` are notes, not evaluated, so are passed over. What
an expression gives is not worked out here: a call with the wrong number of arguments, or
one given text where it needs a number, is found by Azure's own check, `ldo logicapp
validate`.

## Logic Apps' own schema

Microsoft's JSON Schema of the workflow definition language (2016-06-01), the one every
definition's `$schema` names, has not changed since 2018, so it refuses much that the
runtime takes, and misses mistakes it should find. `ldo` ships it corrected: `--schema`
on `ldo logicapp check`, `--schema wdl` on `ldo json check` and `ldo yaml check`, and
`ldo logicapp schema` all use it, offline.

```bash
ldo logicapp check dist/ raw/ --schema --strict
ldo json check dist/logic-router.json --schema wdl   # a bare definition, as a JSON check
ldo logicapp schema --out wdl.schema.json            # the file, for an editor
```

```text
WORKFLOW  LINE  COLUMN  SEVERITY  RULE           MESSAGE
router    41    19      error     schema-one-of  actions.Scope.actions.Call.type: Htpp is not one of ApiConnection, ..., Xslt or JavaScriptCode: did you mean Http?
router    57    25      error     schema-enum    actions.Post.inputs.retryPolicy.type: nonee is not one of "None", Fixed or Exponential: did you mean "None"?
```

Each problem is placed at its line and column in the file as written, whichever shape it
is (code view, ARM resource or bare definition), and named by its path in the definition. A
value a Terraform template has yet to fill in (`${...}`) is passed over, as nothing can be
said of it until it is.

The corrections:

- A value the schema lists (an action's type, a retry policy's, a variable's) is taken in
  lower case too, as Microsoft's own examples write some of them (`"type": "none"`).
- A number, or true or false, may be an expression (`@parameters('retries')`).
- An HTTP sign-in may be a managed identity (`ManagedServiceIdentity`, with `audience` and
  `identity`), and an action may run JavaScript (`JavaScriptCode`), both newer than the
  schema.
- The actions inside a `Foreach`, an `If` and its `else`, a `Switch`'s cases and default, an
  `Until` and a `Scope` are checked as actions: the schema pointed them at the wrong place,
  so it checked none of them.
- An action's type is checked by the form for that type alone, so a misspelt type is named
  once, with the type meant.

The schema is still Microsoft's of 2018 in all else: an action type it has never heard of
is an error, though Azure may take it.

### Pointing an editor at it

The corrected schema is published in the repository, so an editor can read it straight
from there, with no copy to keep:

```text
https://raw.githubusercontent.com/libre-devops/ldo-cli/main/src/libre_devops_helpers/microsoft/logicapps/workflow-definition.schema.json
```

Leave each definition's `$schema` as Microsoft's (Azure checks it), and map files to the
corrected schema in the editor instead, for VS Code in `.vscode/settings.json`:

```json
{
  "json.schemas": [
    {
      "fileMatch": ["dist/logic-*.json"],
      "url": "https://raw.githubusercontent.com/libre-devops/ldo-cli/main/src/libre_devops_helpers/microsoft/logicapps/workflow-definition.schema.json"
    }
  ]
}
```

Swap `main` for a release's tag (`v0.10.0`) to hold to one version. VS Code checks a bare
definition this way; an export wrapping its definition (code view, ARM) is checked by
`ldo logicapp check --schema`, which knows where the definition sits.

### Where it comes from

Microsoft publishes the schema under the MIT licence in
[Azure/logicapps-migration-agent](https://github.com/Azure/logicapps-migration-agent), the
same schema as `schema.management.azure.com`'s once read. The repository keeps Microsoft's
file as it is, with its licence, in
[`third_party/logic-apps`](../third_party/logic-apps/README.md), and
`scripts/wdl_corrections.py` (`just wdl`) writes the corrected file from it, saying why
each correction is made. The corrected file carries Microsoft's notice in full in its
`$comment`, so the notice goes wherever the file does; the corrections are under the MIT
licence too.

