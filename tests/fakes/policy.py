"""Azure Policy fakes: a provider as the providers API returns it, the catalogue of aliases the
shared cases read, and resources and definitions to evaluate."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fakes.ids import SUBSCRIPTION
from fakes.shared_cases import FOLDER
from libre_devops_helpers.microsoft.policy import aliases, definitions
from libre_devops_helpers.microsoft.policy.evaluation import Settings
from libre_devops_helpers.microsoft.policy.resources import Resource

NOW = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-app"
STORAGE = "Microsoft.Storage/storageAccounts"
NSG = "Microsoft.Network/networkSecurityGroups"
SUBNET = "Microsoft.Network/virtualNetworks/subnets"
DIAGNOSTICS = "Microsoft.Insights/diagnosticSettings"
TLS = f"{STORAGE}/minimumTlsVersion"
PUBLIC_BLOBS = f"{STORAGE}/allowBlobPublicAccess"
IP_VALUES = f"{STORAGE}/networkAcls.ipRules[*].value"
RULES = f"{NSG}/securityRules[*]"

# The providers API's answer for Microsoft.Storage, cut down: one alias with no
# defaultPath, so its newest API version's path is read, and one with no name, left out.
STORAGE_PROVIDER: dict[str, Any] = {
    "id": f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Storage",
    "namespace": "Microsoft.Storage",
    "resourceTypes": [
        {
            "resourceType": "storageAccounts",
            "capabilities": "CrossResourceGroupResourceMove, SupportsTags, SupportsLocation",
            "aliases": [
                {
                    "name": TLS,
                    "defaultPath": "properties.minimumTlsVersion",
                    "defaultMetadata": {"type": "String", "attributes": "Modifiable"},
                    "paths": [],
                },
                {
                    "name": IP_VALUES,
                    "defaultPath": "properties.networkAcls.ipRules[*].value",
                    "defaultMetadata": {"type": "String", "attributes": "None"},
                },
                {
                    "name": f"{STORAGE}/sku.name",
                    "paths": [
                        {"apiVersions": ["2019-06-01"], "path": "sku.oldName"},
                        {"apiVersions": ["2023-05-01", "2022-09-01"], "path": "sku.name"},
                    ],
                },
                {"name": "", "defaultPath": "properties.nothing"},
            ],
        },
        {"resourceType": "storageAccounts/blobServices", "capabilities": "None", "aliases": []},
    ],
}


def catalogue() -> aliases.Catalogue:
    """The catalogue the shared cases read."""
    data = json.loads((FOLDER / "policy-eval.json").read_text("utf-8"))
    return aliases.from_json(data["aliases"], source="aliases.json")


def storage(**properties: Any) -> dict[str, Any]:
    """A storage account with ``properties``."""
    return {
        "type": STORAGE,
        "name": "stapp",
        "id": f"{GROUP}/providers/{STORAGE}/stapp",
        "location": "uksouth",
        "properties": properties,
    }


def rule(condition: Any, effect: Any = "deny", **then: Any) -> dict[str, Any]:
    """A rule on storage accounts: the type, then ``condition``."""
    return {
        "if": {"allOf": [{"field": "type", "equals": STORAGE}, condition]},
        "then": {"effect": effect, **then},
    }


def definition(
    policy_rule: dict[str, Any], *, mode: str = "All", parameters: dict[str, Any] | None = None
) -> definitions.Definition:
    """A definition of ``policy_rule``."""
    properties: dict[str, Any] = {"mode": mode, "policyRule": policy_rule}
    if parameters:
        properties["parameters"] = parameters
    return definitions.from_document(properties, name="test-definition")


def settings(
    found: definitions.Definition,
    given: dict[str, Any] | None = None,
    *,
    related: list[dict[str, Any]] | None = None,
    explain: bool = False,
    request: dict[str, Any] | None = None,
) -> Settings:
    """What to evaluate ``found`` with: its parameters resolved, the shared catalogue, NOW."""
    values = definitions.resolve_parameters(found, given or {})
    resources = [Resource.from_json(item) for item in related or []]
    return Settings(values, catalogue(), NOW, resources, request or {}, explain=explain)


MODIFY_TLS: dict[str, Any] = {
    "mode": "All",
    "policyRule": rule(
        {"field": TLS, "notEquals": "TLS1_2"},
        "modify",
        details={"operations": [{"operation": "addOrReplace", "field": TLS, "value": "TLS1_2"}]},
    ),
}
SUITE_TESTS = """\
cases:
  - name: An old TLS version is raised
    resource: RESOURCE
    expect: Modify
  - name: Expected wrongly, so it fails
    resource: RESOURCE
    expect: compliant
  - name: Not readable
    expect: maybe
"""


def write_policy_suite(folder: Path) -> dict[str, Path]:
    """A definition, a resource, the aliases, and tests with a pass, a failure and a problem,
    for the commands that evaluate offline."""
    definitions_folder = folder / "definitions"
    definitions_folder.mkdir(parents=True)
    definition_file = definitions_folder / "raise-tls.json"
    definition_file.write_text(json.dumps(MODIFY_TLS), "utf-8")
    resource = storage(minimumTlsVersion="TLS1_0")
    resource_file = folder / "storage.json"
    resource_file.write_text(json.dumps(resource), "utf-8")
    tests = folder / "tests"
    tests.mkdir()
    text = SUITE_TESTS.replace("RESOURCE", json.dumps(resource))
    (tests / "raise-tls.yaml").write_text(text, "utf-8")
    known = tests / "aliases.json"
    aliases.write(known, catalogue())
    return {
        "policy_definition": definition_file,
        "policy_definitions": definitions_folder,
        "policy_resource": resource_file,
        "policy_aliases": known,
        "policy_tests": tests,
    }
