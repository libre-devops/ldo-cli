"""Cases the Python package and LibreDevOpsHelpers, the PowerShell module, must both meet.

Each file in ``shared/`` is a contract: the tests here run every case against the library,
and the PowerShell module's Pester tests run the same file (its ``tests/shared`` is a copy
of this folder), so the two read, repair, check, get, merge and write alike. Change a case
here first, then copy the folder there. Each file's ``about`` says what its cases hold.

- ``merge.json``: ``core.json_merge`` and Merge-LdoJson
- ``json.json``: ``core.json_text`` and ConvertFrom-LdoJson, Repair-LdoJson, Test-LdoJson
- ``paths.json``: ``core.field_paths`` and Get-LdoJsonValue
- ``yaml-write.json``: ``core.yaml_text`` and ConvertTo-LdoYaml
- ``yaml-read.json``: ``core.yaml_reader`` and LibreDevOpsHelpers' YAML reader
- ``yaml-check.json``: ``core.yaml_check`` and Test-LdoYaml
- ``json-schema.json``: ``core.json_schema`` and Test-LdoYaml and Test-LdoJson -SchemaPath
- ``json-patch.json``: ``core.json_patch`` and Invoke-LdoJsonPatch
- ``wdl-expressions.json``: ``microsoft.logicapps.expressions`` and the LogicApps module's
  expression reader
- ``detection-continuous.json``: ``microsoft.detections.continuous`` and
  Test-LdoDetectionRule, which reads each query with Kusto.Language
- ``detection-action-types.json``: ``microsoft.detections.action_types`` and
  Test-LdoDetectionRule -ActionTypePath
- ``policy-eval.json``: ``microsoft.policy.evaluation`` and LibreDevOpsHelpers' Azure Policy
  evaluator
- ``detection-exclusions.json``: ``microsoft.detections.exclusions`` and the Terraform module
  terraform-msgraph-xdr-custom-detection-rules, whose tests read a copy
- ``tfpolicy-read.json``: ``terraform.reader`` and LibreDevOpsHelpers' HCL reader
- ``tfpolicy-lint.json``: ``terraform.policy.lint`` and Invoke-LdoTfPolicyLint
- ``terraform-coverage.json``: ``terraform.coverage`` and the same check in the Go tool and
  LibreDevOpsHelpers (its cases are what the script the modules carried finds: see
  ``tests/terraform/coverage/test_checks.py``)
- ``pivot.json``: ``microsoft.xdr.pivot`` and Invoke-LdoDefenderPivot (part of it is recorded: see
  ``tests/microsoft/xdr/test_pivot.py``)
- ``keychain.json``: ``core.keychain`` and LibreDevOpsHelpers.Secrets, which share one keychain
- ``secret-command.json``: ``core.secret_command`` and ``core.config_path``, and the same in the Go
  tool. The PowerShell module has no profiles to name a command in, and needs no copy
- ``incident-changes.json``: ``microsoft.incidents.changes`` and Set-LdoDefenderIncident (part
  of it is recorded: see ``tests/microsoft/incidents/test_changes.py``)
- ``aws-sigv4.json``: ``aws.signing`` and ldo-go's signer (recorded from the AWS CLI's own:
  see ``tests/aws/test_signing.py``). LibreDevOpsHelpers calls the AWS CLI, and signs nothing
"""

import json
from pathlib import Path
from typing import Any

FOLDER = Path(__file__).parent / "shared"


def document(name: str) -> dict[str, Any]:
    """The whole of ``shared/<name>.json``: its cases, and whatever they share."""
    whole: dict[str, Any] = json.loads((FOLDER / f"{name}.json").read_text("utf-8"))
    return whole


def cases(name: str) -> list[dict[str, Any]]:
    """The cases in ``shared/<name>.json``."""
    found: list[dict[str, Any]] = document(name)["cases"]
    return found


def ids(found: list[dict[str, Any]]) -> list[str]:
    """Each case's name, for pytest's ids."""
    return [case["name"] for case in found]


def shape(value: Any) -> Any:
    """``value`` as the cases compare it: key order kept, numbers by value, and true never
    1, so two values have the same shape only when JSON would call them the same."""
    if isinstance(value, dict):
        return ("object", [(key, shape(item)) for key, item in value.items()])
    if isinstance(value, list):
        return ("array", [shape(item) for item in value])
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return (type(value).__name__, value)
    return ("number", float(value))


def typed_shape(value: Any) -> Any:
    """``value`` as the YAML reading cases compare it: as ``shape``, but a whole number is
    never a float, since YAML types ``10`` and ``10.0`` apart."""
    if isinstance(value, dict):
        return ("object", [(key, typed_shape(item)) for key, item in value.items()])
    if isinstance(value, list):
        return ("array", [typed_shape(item) for item in value])
    return (type(value).__name__, value)
