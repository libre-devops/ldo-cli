# Logic Apps' workflow definition schema

`workflowDefinitionSchema.json` is Microsoft's JSON Schema of the Workflow Definition
Language (2016-06-01), byte for byte as Microsoft publishes it, under the MIT licence in
`LICENSE` beside it, in
[Azure/logicapps-migration-agent](https://github.com/Azure/logicapps-migration-agent/blob/9138077cc6b104178aeab388aec2ba6ebadd1aa3/src/workflowSchema/workflowDefinitionSchema.json)
(commit `9138077c`). Read as JSON, it is the schema every definition's `$schema` names,
<https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json>,
which has not changed since 2018.

It is not shipped as it is. `scripts/wdl_corrections.py` (`just wdl`) corrects it, saying
why each correction is made, and writes the result into the package as
`microsoft/logicapps/workflow-definition.schema.json`, with Microsoft's notice in its
`$comment`. A test checks the file shipped is what the script makes of this one. To take a
newer schema from Microsoft, replace both files here from the same commit, say which in
this note, and run `just wdl`.
